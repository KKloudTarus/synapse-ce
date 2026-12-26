package pkgmentions

import (
	"bufio"
	"context"
	"errors"
	"io"
)

const (
	maxNameParts = 16  // parts of a name between separators, such as 3 in google-cloud-storage
	maxNameBytes = 214 // of a name without its separators. npm allows no more
)

// search looks for names in text. It compares them without their separators, so foo-bar, foo_bar, foo.bar and foobar are
// one name.
type search struct {
	keys      map[string][]string // by name
	endings   [256][256]bool      // the last two characters of the names, 0 before a single one
	mentioned map[string]bool
	remaining int64

	run    []byte // the current run without its separators
	starts []part // its last parts
	inPart bool
	long   bool // the part is longer than any name

	counts bool // the words of the file count here
	words  int  // since the start of the line, up to 1
	last   [2]byte
	ticks  int // in the line
}

// part is where a part starts in the run. The first character of a glued one can belong to what stands before it, as in
// python -mgunicorn and "set -e\ngunicorn".
type part struct {
	start int
	glued bool
}

// add looks for name. A name that no text can match counts as mentioned.
func (s *search) add(name, key string) {
	var squashed []byte
	parts, inPart := 0, false
	for i := range len(name) {
		c := lower(name[i])
		if isNameByte(c) {
			squashed = append(squashed, c)
			if !inPart {
				parts++
			}
		}
		inPart = isNameByte(c)
	}
	if name == "" {
		return
	}
	if len(squashed) == 0 || len(squashed) > maxNameBytes || parts > maxNameParts {
		s.mentioned[key] = true
		return
	}
	s.keys[string(squashed)] = append(s.keys[string(squashed)], key)
	s.endings[ending(squashed)][squashed[len(squashed)-1]] = true
}

// ending returns the character before the last one.
func ending(name []byte) byte {
	if len(name) < 2 {
		return 0
	}
	return name[len(name)-2]
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func isNameByte(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' }

func (s *search) read(ctx context.Context, r io.Reader, kind kind) error {
	reader, ok := r.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(r)
	}
	s.last, s.ticks, s.words = [2]byte{}, 0, 0
	s.endRun()
	text := &sourceText{all: kind == config, style: kind == style, imports: kind == python}
	s.counts = text.all
	buffer := make([]byte, 64<<10)
	for {
		n, err := reader.Read(buffer)
		if len(s.keys) == 0 {
			return nil
		}
		for _, c := range buffer[:n] {
			s.next(c, text)
		}
		if errors.Is(err, io.EOF) {
			s.next('\n', text)
			return nil
		}
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// sourceText decides which words of source are in strings. The code itself is read for imports elsewhere. From the
// first quote of a line, all words count, also on the next line when a backslash continues it. After the start of a
// triple-quoted string, a template literal or a here document, the whole rest of the file does.
//
// In a style sheet, words count after an open parenthesis, also on later lines.
type sourceText struct {
	all, style, imports bool
	open                int // parentheses of a style sheet
}

func (s *search) next(c byte, text *sourceText) {
	if c == '\r' {
		return // it stands before a line end
	}
	if l := lower(c); isNameByte(l) {
		if s.last == [2]byte{'<', '<'} { // a here document, or a shift, which costs nothing
			text.all, s.counts = true, true
		}
		if !s.inPart {
			s.startPart(s.last[1] == '-' && l == 'm' || s.last[1] == '\\' && (l == 'n' || l == 't' || l == 'r'))
		}
		s.last = [2]byte{}
		if s.long = s.long || len(s.run)-s.starts[len(s.starts)-1].start > maxNameBytes; !s.long {
			s.run = append(s.run, l)
		}
		return
	}
	if s.inPart {
		s.endPart(text.imports)
	}
	switch c {
	case '-', '_', '.', '/', '@', '\\':
		if s.last == [2]byte{'<', '<'} {
			return // <<-NAME
		}
	default:
		s.endRun()
	}
	switch c {
	case '@':
		s.counts = s.counts || text.style
	case '(':
		if text.style {
			s.counts = true
			text.open++
		}
	case ')':
		text.open = max(text.open-1, 0)
	case '\n':
		if s.ticks%2 == 1 {
			text.all = true
		}
		s.counts, s.ticks, s.words = text.all || text.style && text.open > 0 || s.counts && s.last[1] == '\\', 0, 0
	case '"', '\'':
		s.counts = true
		if s.last == [2]byte{c, c} {
			text.all = true
		}
		if s.last == [2]byte{'<', '<'} {
			return // <<"NAME"
		}
	case '`':
		s.counts = true
		s.ticks++
	case '~':
		if s.last == [2]byte{'<', '<'} {
			return // <<~NAME
		}
	}
	s.last = [2]byte{s.last[1], c}
}

func (s *search) startPart(glued bool) {
	if len(s.starts) == maxNameParts {
		if s.starts[0].start > 1<<13 { // move the rest to the front, seldom enough to cost nothing
			offset := s.starts[1].start
			s.run = append(s.run[:0], s.run[offset:]...)
			for i := range s.starts {
				s.starts[i].start -= offset
			}
		}
		copy(s.starts, s.starts[1:])
		s.starts = s.starts[:maxNameParts-1]
	}
	s.starts = append(s.starts, part{len(s.run), glued})
	s.inPart = true
}

func (s *search) endPart(python bool) {
	s.inPart = false
	if s.long {
		s.endRun()
		return
	}
	if s.words++; s.words == 1 {
		// An import that the import analysis cannot tie to a package can still tell its name.
		first := string(s.run[s.starts[len(s.starts)-1].start:])
		s.counts = s.counts || python && (first == "import" || first == "from")
	}
	if !s.counts {
		return
	}
	// Every sequence of parts that ends here can be a name.
	for i := len(s.starts) - 1; i >= 0; i-- {
		name := s.run[s.starts[i].start:]
		if len(name) > maxNameBytes+1 {
			return
		}
		s.mention(name)
		if s.starts[i].glued && len(name) > 1 {
			s.mention(name[1:])
		}
	}
}

func (s *search) mention(name []byte) {
	if !s.endings[ending(name)][name[len(name)-1]] {
		return
	}
	if keys, found := s.keys[string(name)]; found {
		for _, key := range keys {
			s.mentioned[key] = true
		}
		delete(s.keys, string(name)) // it is found, however often it follows
	}
}

func (s *search) endRun() {
	s.run, s.starts, s.inPart, s.long = s.run[:0], s.starts[:0], false, false
}

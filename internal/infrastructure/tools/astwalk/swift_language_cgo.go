//go:build cgo

package astwalk

/*
#include <stdint.h>
#include <stdlib.h>

// TSLanguage from the bundled Swift grammar (swift/parser.h, language version 14), field for field.
typedef struct {
	uint32_t version;
	uint32_t symbol_count;
	uint32_t alias_count;
	uint32_t token_count;
	uint32_t external_token_count;
	uint32_t state_count;
	uint32_t large_state_count;
	uint32_t production_id_count;
	uint32_t field_count;
	uint16_t max_alias_sequence_length;
	const void *parse_table;
	const void *small_parse_table;
	const void *small_parse_table_map;
	const void *parse_actions;
	const void *symbol_names;
	const void *field_names;
	const void *field_map_slices;
	const void *field_map_entries;
	const void *symbol_metadata;
	const void *public_symbol_map;
	const void *alias_map;
	const void *alias_sequences;
	const void *lex_modes;
	void (*lex_fn)(void);
	void (*keyword_lex_fn)(void);
	uint16_t keyword_capture_token;
	struct {
		const void *states;
		const void *symbol_map;
		void *(*create)(void);
		void (*destroy)(void *);
		void (*scan)(void);
		void (*serialize)(void);
		void (*deserialize)(void);
	} external_scanner;
	const void *primary_state_ids;
} swift_language;

// The scanner state is one uint32_t, the count of "#" in the open raw string.
static void *swift_scanner_create(void) { return calloc(1, sizeof(uint32_t)); }

static const void *swift_language_with_scanner_state(const void *bundled) {
	static swift_language patched;
	if (*(const uint32_t *)bundled != 14) return bundled;
	patched = *(const swift_language *)bundled;
	patched.external_scanner.create = swift_scanner_create;
	return &patched;
}
*/
import "C"

import (
	"reflect"
	"unsafe"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/swift"
)

// swiftLanguage returns the bundled Swift grammar with a corrected scanner allocation. The bundled scanner
// allocates zero bytes for its state and then reads and writes that state out of bounds, so on musl the same
// raw string could parse differently from one run to the next.
func swiftLanguage() *sitter.Language {
	return sitter.NewLanguage(unsafe.Pointer(C.swift_language_with_scanner_state(languagePointer(swift.GetLanguage()))))
}

// languagePointer reads the C grammar pointer, which sitter.Language does not export.
func languagePointer(lang *sitter.Language) unsafe.Pointer {
	return reflect.ValueOf(lang).Elem().FieldByName("ptr").UnsafePointer()
}

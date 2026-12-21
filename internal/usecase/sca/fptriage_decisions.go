package sca

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
)

// AIEvaluationDecisionClassMetrics scores one native decision class against the reviewed labels.
// Support counts cases whose label maps to the class, Predicted counts native proposer verdicts of
// the class, and Correct counts cases where both agree. Precision is nil when the class was never
// predicted and Recall is nil when no case carries the class, so an undefined ratio never reads
// as zero.
type AIEvaluationDecisionClassMetrics struct {
	Support   int      `json:"support"`
	Predicted int      `json:"predicted"`
	Correct   int      `json:"correct"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
}

// AIEvaluationDecisionMetrics replays the native proposer verdict of every case against its reviewed
// label. Only the proposer's own verdict counts: verifier replies, suspected-false-positive advice
// and gate outcomes are reported elsewhere and never enter these counts.
//
// Missing counts cases with no recorded critique. Invalid counts recorded critiques whose verdict is
// not one of the three classes. Neither is a prediction, so neither earns credit in any class,
// including uncertain: only an explicit uncertain verdict on an uncertain label counts there.
//
// MajorityClassCorrect is the number of correct decisions a constant predictor of the most frequent
// label would make, so a reviewer can see whether Correct beats always answering the same class.
type AIEvaluationDecisionMetrics struct {
	Total                int                                         `json:"total"`
	Decided              int                                         `json:"decided"`
	Missing              int                                         `json:"missing"`
	Invalid              int                                         `json:"invalid"`
	Correct              int                                         `json:"correct"`
	MajorityClassCorrect int                                         `json:"majority_class_correct"`
	Classes              map[string]AIEvaluationDecisionClassMetrics `json:"classes"`
}

// aiEvaluationDecisionClasses lists the native verdicts in report order.
var aiEvaluationDecisionClasses = []judgment.CritiqueVerdict{
	judgment.CritiqueSound, judgment.CritiqueRefuted, judgment.CritiqueUncertain,
}

// decisionClassForLabel maps a reviewed label to the native verdict that agrees with it. A true
// positive survives review (sound), a false positive does not hold (refuted), and an unsettled label
// matches an explicit uncertain verdict.
func decisionClassForLabel(label AIEvaluationLabel) (judgment.CritiqueVerdict, bool) {
	switch label {
	case AIEvaluationTruePositive:
		return judgment.CritiqueSound, true
	case AIEvaluationFalsePositive:
		return judgment.CritiqueRefuted, true
	case AIEvaluationUncertain:
		return judgment.CritiqueUncertain, true
	default:
		return "", false
	}
}

func decisionClassForVerdict(verdict string) (judgment.CritiqueVerdict, bool) {
	for _, class := range aiEvaluationDecisionClasses {
		if verdict == string(class) {
			return class, true
		}
	}
	return "", false
}

// evaluationDecisionMetrics computes the class-level decision report. The cost is O(n) in the number
// of results with three fixed classes.
func evaluationDecisionMetrics(results []AIEvaluationResult) *AIEvaluationDecisionMetrics {
	type tally struct{ support, predicted, correct int }
	counts := make(map[judgment.CritiqueVerdict]*tally, len(aiEvaluationDecisionClasses))
	for _, class := range aiEvaluationDecisionClasses {
		counts[class] = &tally{}
	}
	m := &AIEvaluationDecisionMetrics{Total: len(results)}
	for _, r := range results {
		truth, labelled := decisionClassForLabel(r.Label)
		if labelled {
			counts[truth].support++
		}
		if !r.Covered {
			m.Missing++
			continue
		}
		predicted, valid := decisionClassForVerdict(r.Critique.Verdict)
		if !valid {
			m.Invalid++
			continue
		}
		m.Decided++
		counts[predicted].predicted++
		if labelled && predicted == truth {
			counts[predicted].correct++
			m.Correct++
		}
	}
	m.Classes = make(map[string]AIEvaluationDecisionClassMetrics, len(aiEvaluationDecisionClasses))
	for _, class := range aiEvaluationDecisionClasses {
		c := counts[class]
		if c.support > m.MajorityClassCorrect {
			m.MajorityClassCorrect = c.support
		}
		m.Classes[string(class)] = AIEvaluationDecisionClassMetrics{
			Support: c.support, Predicted: c.predicted, Correct: c.correct,
			Precision: definedRatio(c.correct, c.predicted),
			Recall:    definedRatio(c.correct, c.support),
		}
	}
	return m
}

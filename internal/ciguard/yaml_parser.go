package ciguard

import (
	"fmt"
	"strings"
)

// UsesRef records one `uses:` directive found in a workflow file along with its trailing comment.
type UsesRef struct {
	Value   string
	Comment string
	Line    int
}

// JobSpec holds the parsed security-relevant fields of a GitHub Actions job.
type JobSpec struct {
	Name        string
	Needs       []string
	If          string
	Permissions map[string]string
	HasPerms    bool
	ContinueErr bool
	Concurrency map[string]any
	Outputs     map[string]string
	Steps       []StepSpec
}

// StepSpec holds parsed fields of one step inside a job.
type StepSpec struct {
	Name        string
	ID          string
	If          string
	Uses        string
	Shell       string
	Run         string
	ContinueErr bool
	With        map[string]string
	Env         map[string]string
}

// WorkflowSpec holds parsed security-relevant fields of a GitHub Actions workflow.
type WorkflowSpec struct {
	Name        string
	Triggers    []string
	Permissions map[string]string
	HasPerms    bool
	Concurrency map[string]any
	Jobs        map[string]*JobSpec
	UsesRefs    []UsesRef
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func stripYAMLQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func splitInlineComment(s string) (val, comment string) {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || s[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i:])
			}
		}
	}
	return strings.TrimSpace(s), ""
}

func parseFlowMap(s string) map[string]string {
	out := map[string]string{}
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") || !strings.HasSuffix(s, "}") {
		return out
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return out
	}
	for _, part := range strings.Split(inner, ",") {
		k, v, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		out[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
	}
	return out
}

func parseFlowList(s string) []string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return nil
		}
		var out []string
		for _, part := range strings.Split(inner, ",") {
			out = append(out, stripYAMLQuotes(part))
		}
		return out
	}
	if s == "" {
		return nil
	}
	return []string{stripYAMLQuotes(s)}
}

func collectBlockScalar(lines []string, start int, parentIndent int) (string, int) {
	var body []string
	minIndent := -1
	i := start
	for i < len(lines) {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			body = append(body, "")
			i++
			continue
		}
		ind := leadingSpaces(raw)
		if ind <= parentIndent {
			break
		}
		if minIndent < 0 || ind < minIndent {
			minIndent = ind
		}
		body = append(body, raw)
		i++
	}
	var out []string
	for _, raw := range body {
		if strings.TrimSpace(raw) == "" {
			out = append(out, "")
			continue
		}
		if minIndent > 0 && len(raw) >= minIndent {
			out = append(out, raw[minIndent:])
		} else {
			out = append(out, raw)
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n", i
}

// ParseWorkflow extracts triggers, permissions, concurrency, jobs, steps, and all `uses:` pins from a workflow YAML.
func ParseWorkflow(name, src string) (*WorkflowSpec, error) {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	lines := strings.Split(src, "\n")
	wf := &WorkflowSpec{
		Name: name,
		Jobs: map[string]*JobSpec{},
	}

	// Collect all uses: occurrences across the entire file for pin enforcement.
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		check := trimmed
		if strings.HasPrefix(check, "- ") {
			check = strings.TrimSpace(check[2:])
		}
		if strings.HasPrefix(check, "uses:") {
			rest := strings.TrimSpace(strings.TrimPrefix(check, "uses:"))
			val, comment := splitInlineComment(rest)
			wf.UsesRefs = append(wf.UsesRefs, UsesRef{
				Value:   stripYAMLQuotes(val),
				Comment: comment,
				Line:    i + 1,
			})
		}
	}

	// Top-level sections
	section := ""
	var curJob *JobSpec
	jobIndent := -1
	jobSub := ""
	var curStep *StepSpec
	stepIndent := -1
	stepSub := ""
	subIndent := -1

	for i := 0; i < len(lines); {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		ind := leadingSpaces(raw)

		if ind == 0 {
			jobSub = ""
			stepSub = ""
			curJob = nil
			curStep = nil
			k, rest, ok := strings.Cut(trimmed, ":")
			if !ok {
				i++
				continue
			}
			key := stripYAMLQuotes(k)
			val, _ := splitInlineComment(rest)
			switch key {
			case "on":
				section = "on"
				if val != "" && !strings.HasPrefix(val, "#") {
					wf.Triggers = append(wf.Triggers, parseFlowList(val)...)
				}
			case "permissions":
				section = "permissions"
				wf.HasPerms = true
				wf.Permissions = parseFlowMap(val)
			case "concurrency":
				section = "concurrency"
				wf.Concurrency = map[string]any{}
			case "jobs":
				section = "jobs"
			default:
				section = key
			}
			i++
			continue
		}

		switch section {
		case "on":
			if ind == 2 {
				k, _, ok := strings.Cut(trimmed, ":")
				if ok {
					wf.Triggers = append(wf.Triggers, stripYAMLQuotes(k))
				}
			}
		case "permissions":
			if ind == 2 {
				k, rest, ok := strings.Cut(trimmed, ":")
				if ok {
					v, _ := splitInlineComment(rest)
					if wf.Permissions == nil {
						wf.Permissions = map[string]string{}
					}
					wf.Permissions[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
				}
			}
		case "concurrency":
			if ind == 2 {
				k, rest, ok := strings.Cut(trimmed, ":")
				if ok {
					v, _ := splitInlineComment(rest)
					v = stripYAMLQuotes(v)
					if v == "true" {
						wf.Concurrency[stripYAMLQuotes(k)] = true
					} else if v == "false" {
						wf.Concurrency[stripYAMLQuotes(k)] = false
					} else {
						wf.Concurrency[stripYAMLQuotes(k)] = v
					}
				}
			}
		case "jobs":
			if ind == 2 && strings.HasSuffix(strings.SplitN(trimmed, "#", 2)[0], ":") || (ind == 2 && strings.Contains(trimmed, ":")) {
				k, _, _ := strings.Cut(trimmed, ":")
				jobName := stripYAMLQuotes(k)
				curJob = &JobSpec{Name: jobName, Permissions: map[string]string{}, Outputs: map[string]string{}}
				wf.Jobs[jobName] = curJob
				jobIndent = 2
				jobSub = ""
				curStep = nil
				stepSub = ""
				i++
				continue
			}
			if curJob == nil {
				i++
				continue
			}
			if ind == jobIndent+2 {
				stepSub = ""
				curStep = nil
				k, rest, ok := strings.Cut(trimmed, ":")
				if !ok {
					i++
					continue
				}
				key := stripYAMLQuotes(k)
				val, _ := splitInlineComment(rest)
				jobSub = key
				subIndent = ind
				switch key {
				case "needs":
					curJob.Needs = parseFlowList(val)
				case "if":
					curJob.If = stripYAMLQuotes(val)
				case "continue-on-error":
					curJob.ContinueErr = stripYAMLQuotes(val) == "true"
				case "permissions":
					curJob.HasPerms = true
					curJob.Permissions = parseFlowMap(val)
				case "concurrency":
					curJob.Concurrency = map[string]any{}
				case "outputs":
					curJob.Outputs = map[string]string{}
				case "steps":
					curJob.Steps = nil
				}
				i++
				continue
			}
			if jobSub == "permissions" && ind > subIndent {
				k, rest, ok := strings.Cut(trimmed, ":")
				if ok {
					v, _ := splitInlineComment(rest)
					if curJob.Permissions == nil {
						curJob.Permissions = map[string]string{}
					}
					curJob.Permissions[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
				}
			} else if jobSub == "outputs" && ind > subIndent {
				k, rest, ok := strings.Cut(trimmed, ":")
				if ok {
					v, _ := splitInlineComment(rest)
					curJob.Outputs[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
				}
			} else if jobSub == "concurrency" && ind > subIndent {
				k, rest, ok := strings.Cut(trimmed, ":")
				if ok {
					v, _ := splitInlineComment(rest)
					v = stripYAMLQuotes(v)
					if v == "true" {
						curJob.Concurrency[stripYAMLQuotes(k)] = true
					} else if v == "false" {
						curJob.Concurrency[stripYAMLQuotes(k)] = false
					} else {
						curJob.Concurrency[stripYAMLQuotes(k)] = v
					}
				}
			} else if jobSub == "steps" {
				if strings.HasPrefix(trimmed, "- ") && ind <= subIndent+2 {
					curJob.Steps = append(curJob.Steps, StepSpec{With: map[string]string{}, Env: map[string]string{}})
					curStep = &curJob.Steps[len(curJob.Steps)-1]
					stepIndent = ind
					stepSub = ""
					inner := strings.TrimSpace(trimmed[2:])
					k, rest, ok := strings.Cut(inner, ":")
					if ok {
						val, _ := splitInlineComment(rest)
						key := stripYAMLQuotes(k)
						if key == "run" && (val == "|" || val == "|-" || val == ">" || val == ">-") {
							text, next := collectBlockScalar(lines, i+1, stepIndent)
							curStep.Run = text
							i = next
							continue
						}
						applyStepField(curStep, key, val)
						if key == "with" || key == "env" {
							stepSub = key
						}
					}
					i++
					continue
				}
				if curStep != nil {
					if ind == stepIndent+2 {
						k, rest, ok := strings.Cut(trimmed, ":")
						if !ok {
							i++
							continue
						}
						key := stripYAMLQuotes(k)
						val, _ := splitInlineComment(rest)
						stepSub = ""
						if key == "run" && (val == "|" || val == "|-" || val == ">" || val == ">-") {
							text, next := collectBlockScalar(lines, i+1, ind)
							curStep.Run = text
							i = next
							continue
						}
						if key == "with" || key == "env" {
							stepSub = key
							i++
							continue
						}
						applyStepField(curStep, key, val)
					} else if ind > stepIndent+2 && (stepSub == "with" || stepSub == "env") {
						k, rest, ok := strings.Cut(trimmed, ":")
						if ok {
							v, _ := splitInlineComment(rest)
							if stepSub == "with" {
								curStep.With[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
							} else {
								curStep.Env[stripYAMLQuotes(k)] = stripYAMLQuotes(v)
							}
						}
					}
				}
			}
		}
		i++
	}
	if len(wf.Jobs) == 0 {
		return nil, fmt.Errorf("%s: missing jobs", name)
	}
	return wf, nil
}

func applyStepField(step *StepSpec, key, val string) {
	switch key {
	case "name":
		step.Name = stripYAMLQuotes(val)
	case "id":
		step.ID = stripYAMLQuotes(val)
	case "if":
		step.If = stripYAMLQuotes(val)
	case "uses":
		step.Uses = stripYAMLQuotes(val)
	case "shell":
		step.Shell = stripYAMLQuotes(val)
	case "run":
		step.Run = stripYAMLQuotes(val)
	case "continue-on-error":
		step.ContinueErr = stripYAMLQuotes(val) == "true"
	}
}

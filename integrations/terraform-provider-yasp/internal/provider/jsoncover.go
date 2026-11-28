package provider

import "encoding/json"

// jsonCovers reports whether the server's JSON contains everything the configured JSON
// says: objects may have extra keys (server defaults), everything else must be equal.
func jsonCovers(server, configured string) bool {
	var s, c any
	if json.Unmarshal([]byte(server), &s) != nil || json.Unmarshal([]byte(configured), &c) != nil {
		return false
	}
	return covers(s, c)
}

func covers(s, c any) bool {
	switch cv := c.(type) {
	case map[string]any:
		sv, ok := s.(map[string]any)
		if !ok {
			return false
		}
		for k, v := range cv {
			x, present := sv[k]
			if !present {
				// a null the server leaves out is the same as absent
				if v == nil {
					continue
				}
				return false
			}
			if !covers(x, v) {
				return false
			}
		}
		return true
	case []any:
		sv, ok := s.([]any)
		if !ok || len(sv) != len(cv) {
			return false
		}
		for i := range cv {
			if !covers(sv[i], cv[i]) {
				return false
			}
		}
		return true
	default:
		return s == c
	}
}

package provider

import "testing"

func TestJSONCovers(t *testing.T) {
	cases := []struct {
		server, configured string
		want               bool
	}{
		{`{"kind":"http","url":"https://a","method":"GET","expect_status":[200]}`, `{"kind":"http","url":"https://a"}`, true},
		{`{"kind":"http","url":"https://b"}`, `{"kind":"http","url":"https://a"}`, false},
		{`{"kind":"tcp","host":"a","port":443}`, `{"port":443,"host":"a","kind":"tcp"}`, true},
		{`{"headers":[{"name":"x","value":"1"}]}`, `{"headers":[]}`, false},
		{`{"kind":"dns"}`, `{"kind":"dns","resolver":null}`, true},
		{`{"n":1}`, `{"n":1.0}`, true},
		{`{"a":1}`, `not json`, false},
	}
	for _, c := range cases {
		if got := jsonCovers(c.server, c.configured); got != c.want {
			t.Errorf("jsonCovers(%s, %s) = %v, want %v", c.server, c.configured, got, c.want)
		}
	}
}

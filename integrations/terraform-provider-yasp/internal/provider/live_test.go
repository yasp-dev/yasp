package provider

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"
)

// TestLiveRoundTrip runs the provider's request building and response parsing against a
// real yasp server: YASP_URL=http://localhost:8080 YASP_TOKEN=yasp_api_… go test ./...
// It creates, reads, updates and deletes one monitor and one component.
func TestLiveRoundTrip(t *testing.T) {
	url, token := os.Getenv("YASP_URL"), os.Getenv("YASP_TOKEN")
	if url == "" || token == "" {
		t.Skip("set YASP_URL and YASP_TOKEN to run against a server")
	}
	ctx := context.Background()
	c := newClient(url, token, "test")
	if _, err := c.Me(ctx); err != nil {
		t.Fatalf("token: %v", err)
	}

	// --- monitor: create with a minimal check; the server adds defaults
	configured := `{"kind":"http","url":"https://example.com/"}`
	m := monitorModel{
		Name:      types.StringValue("tf live test"),
		Check:     types.StringValue(configured),
		IntervalS: types.Int64Value(300),
		Enabled:   types.BoolValue(false),
		Slug:      types.StringNull(), Kind: types.StringNull(), TimeoutMs: types.Int64Null(), Retries: types.Int64Null(),
		DegradedMs: types.Int64Null(), Quorum: types.StringNull(), DownAfter: types.Int64Null(), UpAfter: types.Int64Null(),
		Probes: types.ListNull(types.StringType),
	}
	body, err := m.body(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out apiMonitor
	if err := c.do(ctx, http.MethodPost, "/monitors", body, &out); err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	m.fill(ctx, &out)
	t.Cleanup(func() { _ = c.do(ctx, http.MethodDelete, "/monitors/"+m.ID.ValueString(), nil, nil) })
	if m.Check.ValueString() != configured {
		t.Errorf("check drifted after create: %s (server: %s)", m.Check.ValueString(), out.Check)
	}
	if m.Kind.ValueString() != "http" || m.IntervalS.ValueInt64() != 300 || m.Enabled.ValueBool() || m.Slug.ValueString() == "" {
		t.Errorf("unexpected monitor: %+v", m)
	}

	// read again: no drift
	var again apiMonitor
	if err := c.do(ctx, http.MethodGet, "/monitors/"+m.ID.ValueString(), nil, &again); err != nil {
		t.Fatal(err)
	}
	before := m
	m.fill(ctx, &again)
	if m.Check != before.Check || m.Quorum != before.Quorum || !m.Probes.Equal(before.Probes) {
		t.Errorf("read changed state: %+v vs %+v", m, before)
	}

	// update the URL and interval
	m.Check = types.StringValue(`{"kind":"http","url":"https://example.org/"}`)
	m.IntervalS = types.Int64Value(120)
	body, _ = m.body(ctx)
	delete(body, "kind")
	if err := c.do(ctx, http.MethodPatch, "/monitors/"+m.ID.ValueString(), body, &out); err != nil {
		t.Fatalf("update monitor: %v", err)
	}
	m.fill(ctx, &out)
	if m.IntervalS.ValueInt64() != 120 || m.Check.ValueString() != `{"kind":"http","url":"https://example.org/"}` {
		t.Errorf("update didn't stick: %+v (server check %s)", m, out.Check)
	}

	// --- component using the monitor
	ids, _ := types.ListValueFrom(ctx, types.StringType, []string{m.ID.ValueString()})
	comp := componentModel{
		Name: types.StringValue("TF live test"), Description: types.StringValue("made by the provider test"),
		Monitors: ids, SLATarget: types.Float64Value(99.9),
		Slug: types.StringNull(), Combine: types.StringNull(), AutoIncident: types.StringNull(),
		ShowUptime: types.BoolNull(), ShowResponseTime: types.BoolNull(),
	}
	var co apiComponent
	if err := c.do(ctx, http.MethodPost, "/components", comp.body(ctx), &co); err != nil {
		t.Fatalf("create component: %v", err)
	}
	comp.fill(ctx, &co)
	t.Cleanup(func() { _ = c.do(ctx, http.MethodDelete, "/components/"+comp.ID.ValueString(), nil, nil) })
	if comp.SLATarget.ValueFloat64() != 99.9 || !comp.Monitors.Equal(ids) || comp.Description.ValueString() != "made by the provider test" {
		t.Errorf("unexpected component: %+v", comp)
	}

	// clearing optional fields in config clears them on the server
	comp.Description = types.StringNull()
	comp.SLATarget = types.Float64Null()
	comp.Monitors = types.ListNull(types.StringType)
	if err := c.do(ctx, http.MethodPatch, "/components/"+comp.ID.ValueString(), comp.body(ctx), &co); err != nil {
		t.Fatalf("update component: %v", err)
	}
	comp.fill(ctx, &co)
	if !comp.Description.IsNull() || !comp.SLATarget.IsNull() || !comp.Monitors.IsNull() {
		t.Errorf("fields not cleared: %+v", comp)
	}

	// delete; a second read is a 404, which Read turns into "gone"
	if err := c.do(ctx, http.MethodDelete, "/components/"+comp.ID.ValueString(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.do(ctx, http.MethodGet, "/components/"+comp.ID.ValueString(), nil, &co); !NotFound(err) {
		t.Errorf("want 404 after delete, got %v", err)
	}
}

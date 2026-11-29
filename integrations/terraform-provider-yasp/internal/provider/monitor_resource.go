package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*monitorResource)(nil)
	_ resource.ResourceWithConfigure   = (*monitorResource)(nil)
	_ resource.ResourceWithImportState = (*monitorResource)(nil)
)

func newMonitorResource() resource.Resource { return &monitorResource{} }

type monitorResource struct{ c *Client }

type monitorModel struct {
	ID         types.String `tfsdk:"id"`
	Slug       types.String `tfsdk:"slug"`
	Name       types.String `tfsdk:"name"`
	Kind       types.String `tfsdk:"kind"`
	Check      types.String `tfsdk:"check"`
	IntervalS  types.Int64  `tfsdk:"interval_s"`
	TimeoutMs  types.Int64  `tfsdk:"timeout_ms"`
	Retries    types.Int64  `tfsdk:"retries"`
	DegradedMs types.Int64  `tfsdk:"degraded_ms"`
	Enabled    types.Bool   `tfsdk:"enabled"`
	Quorum     types.String `tfsdk:"quorum"`
	DownAfter  types.Int64  `tfsdk:"down_after"`
	UpAfter    types.Int64  `tfsdk:"up_after"`
	Probes     types.List   `tfsdk:"probes"`
}

// apiMonitor is the API's monitor representation.
type apiMonitor struct {
	ID       string          `json:"id"`
	Slug     string          `json:"slug"`
	Name     string          `json:"name"`
	Kind     string          `json:"kind"`
	Enabled  bool            `json:"enabled"`
	Check    json.RawMessage `json:"check"`
	Schedule struct {
		IntervalS  int64  `json:"interval_s"`
		TimeoutMs  int64  `json:"timeout_ms"`
		Retries    int64  `json:"retries"`
		DegradedMs *int64 `json:"degraded_ms"`
	} `json:"schedule"`
	Thresholds struct {
		DownAfter int64 `json:"down_after"`
		UpAfter   int64 `json:"up_after"`
	} `json:"thresholds"`
	Quorum string   `json:"quorum"`
	Probes []string `json:"probes"`
}

func (r *monitorResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_monitor"
}

func computedString() []planmodifier.String {
	return []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
}

func computedInt() []planmodifier.Int64 {
	return []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}
}

func (r *monitorResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "A monitor: one check, run on a schedule by one or more probes.",
		Attributes: map[string]schema.Attribute{
			"id":   schema.StringAttribute{Computed: true, PlanModifiers: computedString(), Description: "Monitor id."},
			"slug": schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: computedString(), Description: "Stable identifier; derived from the name when omitted."},
			"name": schema.StringAttribute{Required: true, Description: "Name shown in the dashboard."},
			"kind": schema.StringAttribute{
				Optional: true, Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()},
				Description:   "Set to \"heartbeat\" for a heartbeat monitor, or \"alerts\" for one driven by a monitoring tool's alerts (neither has a check); otherwise taken from check.kind. Changing it replaces the monitor.",
			},
			"check": schema.StringAttribute{
				Optional:    true,
				Description: "The check as JSON, e.g. jsonencode({ kind = \"http\", url = \"https://example.com/health\" }). Kinds: http, tcp, dns, icmp, tls, statuspage, domain, process, smtp, database. Fields the server fills in with defaults don't cause a diff.",
			},
			"interval_s":  schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Seconds between runs (default 60)."},
			"timeout_ms":  schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Timeout per attempt in milliseconds."},
			"retries":     schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Retries within a run before it counts as failed."},
			"degraded_ms": schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Slower than this counts as degraded."},
			"enabled": schema.BoolAttribute{
				Optional: true, Computed: true,
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
				Description:   "Run the monitor (default true).",
			},
			"quorum":     schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: computedString(), Description: "How many probes must agree: majority, any, all or n:2."},
			"down_after": schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Failed runs in a row before down."},
			"up_after":   schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: computedInt(), Description: "Good runs in a row before up again."},
			"probes": schema.ListAttribute{
				ElementType: types.StringType, Optional: true, Computed: true,
				PlanModifiers: []planmodifier.List{listplanmodifier.UseStateForUnknown()},
				Description:   "Probe ids that run it; every active probe when omitted.",
			},
		},
	}
}

func (r *monitorResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := clientFrom(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return
	}
	r.c = c
}

// body builds the API request from the plan: only what's set.
func (m *monitorModel) body(ctx context.Context) (map[string]any, error) {
	b := map[string]any{"name": m.Name.ValueString()}
	setStr := func(k string, v types.String) {
		if !v.IsNull() && !v.IsUnknown() {
			b[k] = v.ValueString()
		}
	}
	setInt := func(k string, v types.Int64) {
		if !v.IsNull() && !v.IsUnknown() {
			b[k] = v.ValueInt64()
		}
	}
	setStr("slug", m.Slug)
	setStr("kind", m.Kind)
	setStr("quorum", m.Quorum)
	setInt("interval_s", m.IntervalS)
	setInt("timeout_ms", m.TimeoutMs)
	setInt("retries", m.Retries)
	setInt("degraded_ms", m.DegradedMs)
	setInt("down_after", m.DownAfter)
	setInt("up_after", m.UpAfter)
	if !m.Enabled.IsNull() && !m.Enabled.IsUnknown() {
		b["enabled"] = m.Enabled.ValueBool()
	}
	if !m.Check.IsNull() && !m.Check.IsUnknown() {
		var check any
		if err := json.Unmarshal([]byte(m.Check.ValueString()), &check); err != nil {
			return nil, fmt.Errorf("check is not valid JSON: %w", err)
		}
		b["check"] = check
	}
	if !m.Probes.IsNull() && !m.Probes.IsUnknown() {
		var ps []string
		if d := m.Probes.ElementsAs(ctx, &ps, false); d.HasError() {
			return nil, fmt.Errorf("probes: %v", d)
		}
		b["probes"] = ps
	}
	return b, nil
}

// fill copies the API's answer into the model, keeping the configured check JSON while the
// server's only adds defaults to it.
func (m *monitorModel) fill(ctx context.Context, a *apiMonitor) {
	m.ID = types.StringValue(a.ID)
	m.Slug = types.StringValue(a.Slug)
	m.Name = types.StringValue(a.Name)
	m.Kind = types.StringValue(a.Kind)
	m.Enabled = types.BoolValue(a.Enabled)
	m.IntervalS = types.Int64Value(a.Schedule.IntervalS)
	m.TimeoutMs = types.Int64Value(a.Schedule.TimeoutMs)
	m.Retries = types.Int64Value(a.Schedule.Retries)
	if a.Schedule.DegradedMs != nil {
		m.DegradedMs = types.Int64Value(*a.Schedule.DegradedMs)
	} else {
		m.DegradedMs = types.Int64Null()
	}
	m.Quorum = types.StringValue(a.Quorum)
	m.DownAfter = types.Int64Value(a.Thresholds.DownAfter)
	m.UpAfter = types.Int64Value(a.Thresholds.UpAfter)
	probes, _ := types.ListValueFrom(ctx, types.StringType, nonNil(a.Probes))
	m.Probes = probes
	server := string(a.Check)
	if server == "" || server == "null" {
		m.Check = types.StringNull()
		return
	}
	if !m.Check.IsNull() && !m.Check.IsUnknown() && jsonCovers(server, m.Check.ValueString()) {
		return
	}
	m.Check = types.StringValue(server)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (r *monitorResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan monitorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, err := plan.body(ctx)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("check"), "Invalid check", err.Error())
		return
	}
	var out apiMonitor
	if err := r.c.do(ctx, http.MethodPost, "/monitors", body, &out); err != nil {
		resp.Diagnostics.AddError("Could not create the monitor", err.Error())
		return
	}
	plan.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *monitorResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st monitorModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out apiMonitor
	if err := r.c.do(ctx, http.MethodGet, "/monitors/"+st.ID.ValueString(), nil, &out); err != nil {
		if NotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Could not read the monitor", err.Error())
		return
	}
	st.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

func (r *monitorResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, st monitorModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, err := plan.body(ctx)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("check"), "Invalid check", err.Error())
		return
	}
	delete(body, "kind")
	var out apiMonitor
	if err := r.c.do(ctx, http.MethodPatch, "/monitors/"+st.ID.ValueString(), body, &out); err != nil {
		resp.Diagnostics.AddError("Could not update the monitor", err.Error())
		return
	}
	plan.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *monitorResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st monitorModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/monitors/"+st.ID.ValueString(), nil, nil); err != nil && !NotFound(err) {
		resp.Diagnostics.AddError("Could not delete the monitor", err.Error())
	}
}

func (r *monitorResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

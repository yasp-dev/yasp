package provider

import (
	"context"
	"fmt"
	"net/http"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*componentResource)(nil)
	_ resource.ResourceWithConfigure   = (*componentResource)(nil)
	_ resource.ResourceWithImportState = (*componentResource)(nil)
)

func newComponentResource() resource.Resource { return &componentResource{} }

type componentResource struct{ c *Client }

type componentModel struct {
	ID               types.String  `tfsdk:"id"`
	Slug             types.String  `tfsdk:"slug"`
	Name             types.String  `tfsdk:"name"`
	Description      types.String  `tfsdk:"description"`
	Monitors         types.List    `tfsdk:"monitors"`
	Combine          types.String  `tfsdk:"combine"`
	AutoIncident     types.String  `tfsdk:"auto_incident"`
	ShowUptime       types.Bool    `tfsdk:"show_uptime"`
	ShowResponseTime types.Bool    `tfsdk:"show_response_time"`
	SLATarget        types.Float64 `tfsdk:"sla_target"`
}

type apiComponent struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Monitors    []struct {
		ID string `json:"id"`
	} `json:"monitors"`
	Combine          string   `json:"combine"`
	AutoIncident     string   `json:"auto_incident"`
	ShowUptime       bool     `json:"show_uptime"`
	ShowResponseTime bool     `json:"show_response_time"`
	SLATarget        *float64 `json:"sla_target"`
}

func (r *componentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_component"
}

func (r *componentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keepBool := []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		Description: "A component: a row on the status page, with its status worked out from its monitors.",
		Attributes: map[string]schema.Attribute{
			"id":          schema.StringAttribute{Computed: true, PlanModifiers: computedString(), Description: "Component id."},
			"slug":        schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: computedString(), Description: "Stable identifier; derived from the name when omitted."},
			"name":        schema.StringAttribute{Required: true, Description: "Name shown on the status page."},
			"description": schema.StringAttribute{Optional: true, Description: "Shown under the name."},
			"monitors": schema.ListAttribute{
				ElementType: types.StringType, Optional: true,
				Description: "Ids of the monitors that decide its status.",
			},
			"combine":            schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: computedString(), Description: "How monitors combine: worst, best or redundant."},
			"auto_incident":      schema.StringAttribute{Optional: true, Computed: true, PlanModifiers: computedString(), Description: "Open incidents automatically on outages: off, draft or publish."},
			"show_uptime":        schema.BoolAttribute{Optional: true, Computed: true, PlanModifiers: keepBool, Description: "Show the uptime percentage."},
			"show_response_time": schema.BoolAttribute{Optional: true, Computed: true, PlanModifiers: keepBool, Description: "Show the response-time chart."},
			"sla_target":         schema.Float64Attribute{Optional: true, Description: "Monthly uptime target in percent, e.g. 99.9."},
		},
	}
}

func (r *componentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	c, ok := clientFrom(req.ProviderData)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return
	}
	r.c = c
}

func (m *componentModel) body(ctx context.Context) map[string]any {
	b := map[string]any{"name": m.Name.ValueString()}
	if !m.Slug.IsNull() && !m.Slug.IsUnknown() {
		b["slug"] = m.Slug.ValueString()
	}
	// description and SLA: always sent so removing them from config clears them
	if m.Description.IsNull() {
		b["description"] = ""
	} else {
		b["description"] = m.Description.ValueString()
	}
	if !m.SLATarget.IsNull() && !m.SLATarget.IsUnknown() {
		b["sla_target"] = m.SLATarget.ValueFloat64()
	} else {
		b["sla_target"] = 0 // clears it
	}
	for k, v := range map[string]types.String{"combine": m.Combine, "auto_incident": m.AutoIncident} {
		if !v.IsNull() && !v.IsUnknown() {
			b[k] = v.ValueString()
		}
	}
	for k, v := range map[string]types.Bool{"show_uptime": m.ShowUptime, "show_response_time": m.ShowResponseTime} {
		if !v.IsNull() && !v.IsUnknown() {
			b[k] = v.ValueBool()
		}
	}
	ids := []string{}
	if !m.Monitors.IsNull() && !m.Monitors.IsUnknown() {
		m.Monitors.ElementsAs(ctx, &ids, false)
	}
	b["monitors"] = ids
	return b
}

func (m *componentModel) fill(ctx context.Context, a *apiComponent) {
	m.ID = types.StringValue(a.ID)
	m.Slug = types.StringValue(a.Slug)
	m.Name = types.StringValue(a.Name)
	if a.Description != nil && *a.Description != "" {
		m.Description = types.StringValue(*a.Description)
	} else {
		m.Description = types.StringNull()
	}
	ids := make([]string, 0, len(a.Monitors))
	for _, x := range a.Monitors {
		ids = append(ids, x.ID)
	}
	if len(ids) == 0 && m.Monitors.IsNull() {
		m.Monitors = types.ListNull(types.StringType)
	} else {
		m.Monitors, _ = types.ListValueFrom(ctx, types.StringType, ids)
	}
	m.Combine = types.StringValue(a.Combine)
	m.AutoIncident = types.StringValue(a.AutoIncident)
	m.ShowUptime = types.BoolValue(a.ShowUptime)
	m.ShowResponseTime = types.BoolValue(a.ShowResponseTime)
	if a.SLATarget != nil {
		m.SLATarget = types.Float64Value(*a.SLATarget)
	} else {
		m.SLATarget = types.Float64Null()
	}
}

func (r *componentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan componentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out apiComponent
	if err := r.c.do(ctx, http.MethodPost, "/components", plan.body(ctx), &out); err != nil {
		resp.Diagnostics.AddError("Could not create the component", err.Error())
		return
	}
	plan.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *componentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var st componentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out apiComponent
	if err := r.c.do(ctx, http.MethodGet, "/components/"+st.ID.ValueString(), nil, &out); err != nil {
		if NotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Could not read the component", err.Error())
		return
	}
	st.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &st)...)
}

func (r *componentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, st componentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var out apiComponent
	if err := r.c.do(ctx, http.MethodPatch, "/components/"+st.ID.ValueString(), plan.body(ctx), &out); err != nil {
		resp.Diagnostics.AddError("Could not update the component", err.Error())
		return
	}
	plan.fill(ctx, &out)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *componentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var st componentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.c.do(ctx, http.MethodDelete, "/components/"+st.ID.ValueString(), nil, nil); err != nil && !NotFound(err) {
		resp.Diagnostics.AddError("Could not delete the component", err.Error())
	}
}

func (r *componentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

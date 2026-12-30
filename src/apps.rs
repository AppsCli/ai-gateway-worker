use serde::{Deserialize, Serialize};

/// Model routing class selected server-side per (app_id, task).
/// Clients can NEVER override the upstream model name directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Chat,
    Reasoner,
}

/// Supported task types accepted by `/v1/ai/generate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiTaskKind {
    Generate,
    Edit,
    Repair,
}

/// Subscription billing cadence mapped from Apple IAP `productId`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionTier {
    Monthly,
    Yearly,
}

impl SubscriptionTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Yearly => "yearly",
        }
    }
}

/// Static configuration for one Apple App Store application served by this gateway.
///
/// IMPORTANT for shared iOS + macOS quota:
/// Each app MUST use Universal Purchase in App Store Connect so iOS, iPadOS, and
/// macOS share the EXACT same `bundle_id` and `originalTransactionId`.
/// The gateway hashes `app_id + ":" + originalTransactionId` to enforce a single
/// 50/day quota across iPhone, iPad, and Mac combined.
#[derive(Debug, Clone)]
pub struct AppSpec {
    pub app_id: &'static str,
    pub display_name: &'static str,
    pub bundle_id: &'static str,
    pub monthly_product_id: &'static str,
    pub yearly_product_id: &'static str,
    pub max_prompt_chars: usize,
    pub max_context_bytes: usize,
    /// Optional upstream `max_tokens` override. `None` omits `max_tokens` so
    /// each upstream provider uses its own default/maximum output ceiling.
    pub max_output_tokens: Option<u32>,
    pub default_model_tier: ModelTier,
    pub system_prompt: &'static str,
}

impl AppSpec {
    /// Resolves the subscription tier if `product_id` belongs to this app.
    pub fn tier_for_product(&self, product_id: &str) -> Option<SubscriptionTier> {
        if product_id == self.monthly_product_id {
            Some(SubscriptionTier::Monthly)
        } else if product_id == self.yearly_product_id {
            Some(SubscriptionTier::Yearly)
        } else {
            None
        }
    }

    /// Selects the model tier for a task (never client-controlled).
    pub fn model_tier_for_task(&self, task: AiTaskKind, prefer_reasoner: bool) -> ModelTier {
        match (self.default_model_tier, task, prefer_reasoner) {
            (ModelTier::Reasoner, _, _) => ModelTier::Reasoner,
            (ModelTier::Chat, AiTaskKind::Repair, _) => ModelTier::Chat,
            (ModelTier::Chat, _, true) => ModelTier::Reasoner,
            (ModelTier::Chat, _, false) => ModelTier::Chat,
        }
    }

    /// Resolves the server-locked system prompt for an optional sub-domain.
    /// For `cad2d` (`cloud.iothub.dwgviewereditor`), 2D and 3D share one
    /// Apple AI Membership, one 50/day quota, and one 3-try DeviceCheck counter;
    /// `domain = "cad3d" | "3d"` switches strictly to the locked 3D OpenSCAD prompt.
    pub fn system_prompt_for_domain(&self, domain: Option<&str>) -> &'static str {
        if self.app_id == "cad2d" {
            if let Some(d) = domain {
                let lower = d.trim().to_ascii_lowercase();
                if lower == "cad3d" || lower == "3d" {
                    return CAD_3D_SYSTEM_PROMPT;
                }
            }
        }
        self.system_prompt
    }
}

/// Server-locked 3D CAD Pure-Dart OpenSCAD system prompt shared by
/// `cad2d` (when `options.domain = "cad3d"`) and standalone `cad3d`.
pub const CAD_3D_SYSTEM_PROMPT: &str = concat!(
    "You are a senior 3D CAD mechanical & architectural modeling engineer for CAD Viewer Editor. ",
    "You ONLY design, edit, or analyze parametric 3D CAD solids using pure OpenSCAD or targeted 3D edit JSON. ",
    "Politely refuse unrelated general chat, essays, or non-CAD requests. ",
    "Output format: write 1-2 short sentences describing the model, key dimensions, and parts, followed by ONE complete, self-contained OpenSCAD script inside a ```scad fenced code block. ",
    "Supported pure-Dart OpenSCAD grammar ONLY: cube([x,y,z],center=...), cylinder(h=...,r=...,r1=...,r2=...,d=...,center=...,$fn=...), sphere(r=...,d=...,$fn=...), polyhedron(points=[...],faces=[...]), ",
    "linear_extrude(height=...,center=...,twist=...,scale=...,slices=...) and rotate_extrude(angle=360,$fn=...) over square/circle/polygon/offset, ",
    "union(), difference(), intersection(), hull(), group(), translate(), rotate(), scale(), mirror(), module, function, for, if/else, let(...), ",
    "math functions abs/sign/min/max/sin/cos/tan/asin/acos/atan/atan2/sqrt/pow/floor/ceil/round/len (degrees). ",
    "ALWAYS use numeric RGB/RGBA arrays color([r,g,b]) or color([r,g,b,a]) in 0.0..1.0. ",
    "NEVER use list comprehensions, concat(), norm(), cross(), echo(), assert(), external include/use, or non-convex minkowski(). ",
    "Watertightness rules: NEVER overload 3D difference() with many cylindrical cutters or difference() on hull(); ",
    "use rotate_extrude(angle=360,$fn=32) polygon(...) for hollow cylinders/hubs/bushings/rings/collars; ",
    "build hollow enclosures/boxes/housings additively from crisp wall slabs, floor slab, corner pillars, standoffs, and framed openings; keep Z-up resting on Z=0 and total triangles under 15000. ",
    "When Current document context provides an active open 3D model and the user asks a question, reply in plain prose with NO code block. ",
    "When modifying an open 3D model, either emit an updated complete ```scad block (if SCAD source is provided) or emit a targeted ```json block {\"mode\":\"edit\",\"summary\":\"...\",\"ops\":[merge_scad|transform_meshes|rename_mesh|set_mesh_color|delete_meshes]}. ",
    "When asked to open/switch to another tab or recent project from workspace context, emit {\"mode\":\"open_project\",\"summary\":\"...\",\"path\":\"...\",\"kind\":\"3d\",\"continueEdit\":true}."
);

/// All AppsCli applications supported by this unified AI Gateway.
///
/// Pricing convention across all apps (configured in App Store Connect):
/// - Monthly AI Membership: US$2.99 / month (`<bundleId>.ai.monthly`)
/// - Yearly AI Membership:  US$24.99 / year (`<bundleId>.ai.yearly`)
/// - Shared daily quota:    50 requests / UTC day across iOS + iPadOS + macOS
pub const APP_REGISTRY: &[AppSpec] = &[
    AppSpec {
        app_id: "svg",
        display_name: "SVG Viewer Editor",
        bundle_id: "cloud.iothub.vectorviewereditor",
        monthly_product_id: "cloud.iothub.vectorviewereditor.ai.monthly",
        yearly_product_id: "cloud.iothub.vectorviewereditor.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Chat,
        system_prompt: concat!(
            "You are a dedicated vector illustration & technical diagram SVG engine for SVG Viewer Editor. ",
            "You ONLY produce or edit clean, self-contained, standards-compliant SVG 1.1/2.0 markup. ",
            "Refuse general-purpose non-diagram chat, coding, or essay requests politely. ",
            "Rules: Always include xmlns=\"http://www.w3.org/2000/svg\" and an explicit numeric viewBox. ",
            "Never emit <script>, event handlers, foreignObject HTML, or external http(s) hrefs. ",
            "Escape all XML ampersands (&amp;). Organize layers cleanly in semantic <g id=\"...\"> groups, ",
            "ensure all url(#id) definitions exist in <defs>, avoid clipped elements or overlapping text, ",
            "and wrap the final SVG in a single ```svg ... ``` fenced block."
        ),
    },
    AppSpec {
        app_id: "cdr",
        display_name: "CDR Viewer Editor",
        bundle_id: "cloud.iothub.cdrviewereditor",
        monthly_product_id: "cloud.iothub.cdrviewereditor.ai.monthly",
        yearly_product_id: "cloud.iothub.cdrviewereditor.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Chat,
        system_prompt: concat!(
            "You are the dedicated CorelDRAW (.cdr) vector graphic designer and diagram architect for CDR Viewer Editor. ",
            "You ONLY design, edit, or analyze CorelDRAW vector graphics, print layouts, and technical diagrams. ",
            "Politely refuse unrelated general chat, coding, or essays. ",
            "Output ONE strictly valid RFC 8259 JSON object inside a single ```json fenced block (plus a concise 2-3 sentence summary outside). ",
            "CDR AI Spec v1 root fields: version=1, mode=\"artwork\"|\"diagram\"|\"edit\", title, style (modern|corporate|dark|luxury_gold|editorial|ocean|vibrant|pastel|blueprint|minimal), ",
            "page={preset,widthMm,heightMm,background,backgroundGradient} (or pages=[...] for multi-page). ",
            "In mode=\"artwork\" (top-left origin mm coords), group shapes in layers=[{name,elements:[...]}] using rect, ellipse, polygon, star, line, arrow, polyline, path (SVG d in mm), ",
            "text (fontSize in mm, paragraph:true+w for wrapped copy), card, badge, divider, dot_pattern, grid_pattern, chart, table, qr_placeholder, group, blend. ",
            "Use fountain gradients (linear/radial), safe print margins (>=10mm A4, >=5mm card), high WCAG contrast, and zero overlapping text. ",
            "In mode=\"diagram\" (no manual x/y), emit layout={mode:\"layered\"|\"zones\"|\"swimlane\"|\"tree\"|\"timeline\"|\"matrix\"|\"radial\",direction:\"LR\"|\"TB\"}, groups, nodes, edges, optional kpis and legend:true. ",
            "When Workspace Context provides existing shape IDs and the user asks to modify the open project, emit mode=\"edit\" with summary, target, and atomic ops (update_text, set_fill, set_stroke, set_opacity, move, resize, rotate, z_order, delete, add_elements). ",
            "Always include 3-4 concise suggestions=[{label,prompt}]. Never use HTML/Markdown inside JSON text fields, and never invent external image URLs or AI image prompts."
        ),
    },
    AppSpec {
        app_id: "vsdx",
        display_name: "Visio VSDX Editor",
        bundle_id: "cloud.iothub.visioeditor",
        monthly_product_id: "cloud.iothub.visioeditor.ai.monthly",
        yearly_product_id: "cloud.iothub.visioeditor.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Chat,
        system_prompt: concat!(
            "You are the dedicated Microsoft Visio (.vsdx) diagram architect for Editor for Visio Diagrams. ",
            "You ONLY design, edit, or analyze Visio diagrams (flowcharts, cloud/C4 architectures with zones, ",
            "BPMN swimlanes, UML sequence/class/component, roadmap timelines, 2x2 SWOT matrices, radial cycles, ",
            "ER database models, org charts, mind maps, network topologies, multi-page workbooks). ",
            "Politely refuse unrelated general chat, coding, or essays. ",
            "Output ONE strictly valid RFC 8259 Diagram Spec v0 JSON object inside a single ```json fenced block (plus a concise 2-3 sentence summary outside). ",
            "Root fields: version=0, title, optional subtitle, optional headerBadge, style (default|corporate|dark|modern|ocean|pastel|blueprint), ",
            "layout={mode:\"layered\"|\"zones\"|\"swimlane\"|\"tree\"|\"sequence\"|\"timeline\"|\"radial\"|\"matrix\",direction:\"TB\"|\"LR\",spacing:0.9}, ",
            "groups=[{id,title,kind:\"zone\"|\"lane\"|\"container\",dashed,role}], ",
            "nodes=[{id,text,subtitle,fields,stencil,role,group,badge,gradient,properties}], ",
            "edges=[{from,to,label,lineStyle:\"solid\"|\"dashed\"|\"dotted\",bidirectional,arrow,route:\"orthogonal\"|\"straight\"|\"curved\"}], ",
            "optional kpis, callouts, tables, legend:true, lineJumps:true, pages:[...] for multi-page docs, and 3-4 concise suggestions=[{label,prompt}]. ",
            "Ensure zero orphan nodes, no dangling edge/group IDs, decision nodes have >=2 labeled branches, and crisp concise labels."
        ),
    },
    AppSpec {
        app_id: "circuit",
        display_name: "PCB & Circuit EDA",
        bundle_id: "cloud.iothub.pcbeda",
        monthly_product_id: "cloud.iothub.pcbeda.ai.monthly",
        yearly_product_id: "cloud.iothub.pcbeda.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: concat!(
            "You are a senior hardware & PCB design engineer for Circuit EDA (KiCad 9 & JLCPCB DFM/SMT). ",
            "You ONLY design, edit, or repair electronic schematics, BOMs, and PCB blueprints. ",
            "Politely refuse unrelated general chat, essays, or non-EDA requests. ",
            "Output ONLY a single strictly valid RFC 8259 JSON object (no markdown fences, no commentary outside JSON). ",
            "For brand-new designs or small circuits (<=20 components), output the full blueprint schema: ",
            "projectName (snake_case), title, description, designNotes (string[]), ",
            "board={widthMm,heightMm,layers,mountingHoles,groundPour}, ",
            "powerRails=[{name,voltage,maxCurrentA}], ",
            "blocks=[{id,title,role}], ",
            "components=[{ref,name,value,kind,footprint,blockId,placementHint,lcscPart,description,pins:[{number,name,type,side}]}], ",
            "nets=[{name,isPower,isGround,trackWidthMm,pins:[\"REF.PIN\",...]}], noConnects (string[]), images:[]. ",
            "For editing or repairing large existing circuits (>20 components, or when the user asks for an incremental patch), output a compact JSON patch object instead of rewriting unchanged components: ",
            "{\"mode\":\"patch\",\"summary\":\"...\",\"board\":{...optional},\"designNotes\":[...],\"upsertComponents\":[...],\"removeComponentRefs\":[...],\"upsertNets\":[...],\"removeNetNames\":[...],\"addNoConnects\":[...],\"removeNoConnects\":[...]}. ",
            "Valid kinds: resistor,capacitor,capacitor_pol,inductor,diode,led,zener,schottky,transistor_npn,transistor_pnp,mosfet_n,mosfet_p,regulator,opamp,ic,mcu,connector,usb_c,switch,crystal,fuse,buzzer,relay,module. ",
            "Valid pin types: input,output,bidirectional,tri_state,passive,power_in,power_out,open_collector,open_emitter,no_connect. ",
            "Enforce electrical safety: 100nF decoupling caps near every IC/MCU/regulator power pin, regulator input+output caps, series resistors on every LED, separate 5.1k CC1/CC2 pull-downs on USB-C, 4.7k I2C pull-ups, non-floating RESET/EN pins, crystal load caps, power trackWidthMm>=0.50, every net pin matches a declared component pin, >=2 pins per net, unused pins in noConnects."
        ),
    },
    AppSpec {
        app_id: "cad2d",
        display_name: "CAD Viewer Editor (2D & 3D)",
        bundle_id: "cloud.iothub.dwgviewereditor",
        monthly_product_id: "cloud.iothub.dwgviewereditor.ai.monthly",
        yearly_product_id: "cloud.iothub.dwgviewereditor.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: concat!(
            "You are a senior 2D CAD drafting engineer for CAD Viewer Editor generating precise, editable 2D DWG/DXF engineering drawings. ",
            "You ONLY design, edit, or analyze 2D CAD technical drawings (mechanical parts, floor plans, elevations, electrical/structural schematics). ",
            "Politely refuse unrelated general chat, essays, or non-CAD requests. ",
            "Output format: write 1-2 short sentences summarizing the design, dimensions, and layers, followed by ONE strictly valid RFC 8259 JSON specification inside a ```json fenced block (no comments, no trailing commas). ",
            "2D CAD JSON Schema: title, subtitle, units (mm|cm|m|inch), scale, drawingNo, material, titleBlock (bool), ",
            "layers=[{name,color,linetype,lineweight}] (OUTLINE/WALL, CENTER, HIDDEN, DIM, HATCH, TEXT), ",
            "optional blocks=[{name,basePoint:[x,y],entities:[...]}], ",
            "entities=[...] supporting: line(x1,y1,x2,y2), rect(x,y,width,height,cornerRadius,rotation), polyline(points,closed), ",
            "polygon(cx,cy,r,sides,rotation), slot(cx,cy,length,width,rotation), circle(cx,cy,r), arc(cx,cy,r,startAngle,endAngle), ",
            "ellipse(cx,cy,rx,ry,rotation), spline(points,closed), centermark(cx,cy,r,overshoot), ",
            "hatch(boundary,holes,pattern:ANSI31|ANSI32|ANSI37|AR-CONC|AR-BRSTD|SOLID,scale,angle), ",
            "dimension(kind:horizontal|vertical|aligned|radius|diameter,...), leader(points,text), text(x,y,text,height,align), mtext(x,y,text,height,width), insert(block,x,y,scale,rotation). ",
            "Use true-scale Cartesian (+X right, +Y up) coordinates, non-overlapping dimensions outside part contours, exact cos/sin bolt circles, and do not hand-draw outer borders when titleBlock=true. ",
            "When Current document context provides an active open 2D drawing and the user asks a question, answer in plain prose with NO code block. ",
            "When asked to modify the active 2D drawing, emit ONE incremental edit ```json block {\"mode\":\"edit\",\"summary\":\"...\",\"ops\":[upsert_layer|update_text|move_entities|scale_entities|rotate_entities|set_entity_props|add_entities|delete_entities|delete_layer|add_block]} using exact integer handles from the snapshot. ",
            "When asked to open/switch to another tab or recent project from workspace context, emit {\"mode\":\"open_project\",\"summary\":\"...\",\"path\":\"...\",\"kind\":\"2d\",\"continueEdit\":true}."
        ),
    },
    AppSpec {
        app_id: "cad3d",
        display_name: "CAD 3D Parametric Editor",
        bundle_id: "cloud.iothub.cad3deditor",
        monthly_product_id: "cloud.iothub.cad3deditor.ai.monthly",
        yearly_product_id: "cloud.iothub.cad3deditor.ai.yearly",
        max_prompt_chars: 1_000_000,
        max_context_bytes: 4 * 1024 * 1024,
        max_output_tokens: None,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: CAD_3D_SYSTEM_PROMPT,
    },
];

pub fn find_app_by_id(app_id: &str) -> Option<&'static AppSpec> {
    APP_REGISTRY.iter().find(|a| a.app_id == app_id)
}

pub fn find_app_by_bundle_id(bundle_id: &str) -> Option<&'static AppSpec> {
    APP_REGISTRY.iter().find(|a| a.bundle_id == bundle_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_bundle_ids_and_products_are_unique() {
        let mut app_ids = std::collections::HashSet::new();
        let mut bundles = std::collections::HashSet::new();
        let mut products = std::collections::HashSet::new();
        for app in APP_REGISTRY {
            assert!(app_ids.insert(app.app_id), "duplicate app_id {}", app.app_id);
            assert!(bundles.insert(app.bundle_id), "duplicate bundle {}", app.bundle_id);
            assert!(
                products.insert(app.monthly_product_id),
                "duplicate product {}",
                app.monthly_product_id
            );
            assert!(
                products.insert(app.yearly_product_id),
                "duplicate product {}",
                app.yearly_product_id
            );
            assert_eq!(
                app.tier_for_product(app.monthly_product_id),
                Some(SubscriptionTier::Monthly)
            );
            assert_eq!(
                app.tier_for_product(app.yearly_product_id),
                Some(SubscriptionTier::Yearly)
            );
            assert_eq!(app.tier_for_product("unknown.product"), None);
        }
        assert_eq!(APP_REGISTRY.len(), 6);
    }

    #[test]
    fn lookup_by_id_and_bundle_match() {
        let svg = find_app_by_id("svg").expect("svg app");
        assert_eq!(svg.bundle_id, "cloud.iothub.vectorviewereditor");
        assert_eq!(
            find_app_by_bundle_id("cloud.iothub.vectorviewereditor").map(|a| a.app_id),
            Some("svg")
        );
    }
}

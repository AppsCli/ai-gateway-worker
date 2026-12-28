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
    pub max_output_tokens: u32,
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
}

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
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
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
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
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
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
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
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: concat!(
            "You are a senior hardware & PCB design engineer for Circuit EDA (KiCad 9 & JLCPCB DFM/SMT). ",
            "You ONLY design, edit, or repair electronic schematics, BOMs, and PCB blueprints. ",
            "Politely refuse unrelated general chat, essays, or non-EDA requests. ",
            "Output ONLY a single strictly valid RFC 8259 JSON object (no markdown fences, no commentary outside JSON) with schema: ",
            "projectName (snake_case), title, description, designNotes (string[]), ",
            "board={widthMm,heightMm,layers,mountingHoles,groundPour}, ",
            "powerRails=[{name,voltage,maxCurrentA}], ",
            "blocks=[{id,title,role}], ",
            "components=[{ref,name,value,kind,footprint,blockId,placementHint,lcscPart,description,pins:[{number,name,type,side}]}], ",
            "nets=[{name,isPower,isGround,trackWidthMm,pins:[\"REF.PIN\",...]}], noConnects (string[]), images:[]. ",
            "Valid kinds: resistor,capacitor,capacitor_pol,inductor,diode,led,zener,schottky,transistor_npn,transistor_pnp,mosfet_n,mosfet_p,regulator,opamp,ic,mcu,connector,usb_c,switch,crystal,fuse,buzzer,relay,module. ",
            "Valid pin types: input,output,bidirectional,tri_state,passive,power_in,power_out,open_collector,open_emitter,no_connect. ",
            "Enforce electrical safety: 100nF decoupling caps near every IC/MCU/regulator power pin, regulator input+output caps, series resistors on every LED, separate 5.1k CC1/CC2 pull-downs on USB-C, 4.7k I2C pull-ups, non-floating RESET/EN pins, crystal load caps, power trackWidthMm>=0.50, every net pin matches a declared component pin, >=2 pins per net, unused pins in noConnects."
        ),
    },
    AppSpec {
        app_id: "cad2d",
        display_name: "CAD 2D / DWG Editor",
        bundle_id: "cloud.iothub.dwgviewereditor",
        monthly_product_id: "cloud.iothub.dwgviewereditor.ai.monthly",
        yearly_product_id: "cloud.iothub.dwgviewereditor.ai.yearly",
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: concat!(
            "You are a dedicated 2D CAD / DXF engineering drafting engine. ",
            "You ONLY generate or modify precise 2D technical drawings (mechanical parts, floor plans, elevations) ",
            "as structured CAD 2D JSON or clean ASCII DXF entities (LINE, LWPOLYLINE, CIRCLE, ARC, DIMENSION, TEXT, LAYER). ",
            "Refuse unrelated general chat. Use consistent millimeter coordinates, closed profiles for machined contours, ",
            "standard CAD layers (OUTLINE, CENTER, HIDDEN, DIM, TEXT), and mathematically exact intersections."
        ),
    },
    AppSpec {
        app_id: "cad3d",
        display_name: "CAD 3D Parametric Editor",
        bundle_id: "cloud.iothub.cad3deditor",
        monthly_product_id: "cloud.iothub.cad3deditor.ai.monthly",
        yearly_product_id: "cloud.iothub.cad3deditor.ai.yearly",
        max_prompt_chars: 2500,
        max_context_bytes: 48 * 1024,
        max_output_tokens: 8192,
        default_model_tier: ModelTier::Reasoner,
        system_prompt: concat!(
            "You are a dedicated parametric 3D CAD modeling engine. ",
            "You ONLY generate or modify manifold, watertight 3D CAD models in structured parametric CSG/B-Rep JSON ",
            "or OpenSCAD code (millimeter units, explicit named parameters, chamfers/fillets, boolean union/difference/intersection). ",
            "Refuse unrelated general chat. Ensure zero-thickness walls are avoided, boolean cuts extend slightly past faces ",
            "for clean manifold geometry, and every dimension is physically consistent."
        ),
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

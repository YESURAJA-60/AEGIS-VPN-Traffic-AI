from typing import Any, Dict, List, Optional, Set, Tuple
import pandas as pd
import plotly.graph_objects as go


def _bezier_curve(
    x0: float, y0: float, x1: float, y1: float, steps: int = 24
) -> Tuple[List[float], List[float]]:
    """Generates a smooth cubic Bezier curve between two nodes for a clean, non-cluttered layout."""
    cx0 = x0 + (x1 - x0) * 0.45
    cy0 = y0
    cx1 = x0 + (x1 - x0) * 0.55
    cy1 = y1
    xs: List[float] = []
    ys: List[float] = []
    for i in range(steps + 1):
        t = i / steps
        mt = 1.0 - t
        bx = (mt**3) * x0 + 3 * (mt**2) * t * cx0 + 3 * mt * (t**2) * cx1 + (t**3) * x1
        by = (mt**3) * y0 + 3 * (mt**2) * t * cy0 + 3 * mt * (t**2) * cy1 + (t**3) * y1
        xs.append(bx)
        ys.append(by)
    return xs, ys


def build_cyber_topology_graph(
    flows_df: pd.DataFrame, quarantined_ips: Optional[Set[str]] = None, max_edges: int = 40
) -> go.Figure:
    """
    Builds a symmetrical 3-Tier Enterprise SOC Topology Graph:
    [Internal Hosts] ---> [AEGIS AI Inspection Core] ---> [Sorted External Endpoints]
    """
    blocked = quarantined_ips or set()
    fig = go.Figure()

    if flows_df is None or flows_df.empty:
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15, 23, 42, 0.45)",
            height=410,
            annotations=[
                dict(
                    text="Awaiting telemetry streams to render 3-Tier Cyber Topology...",
                    showarrow=False,
                    font=dict(color="#64748B", size=13),
                )
            ],
        )
        return fig

    recent = flows_df.head(max_edges).copy()
    grouped = (
        recent.groupby(["src_ip", "dst_ip"], as_index=False)
        .agg(
            packets=("packet_count", "sum"),
            bytes_total=("total_bytes", "sum"),
            is_vpn=("is_vpn", "max"),
            threat_level=("threat_level", "first"),
            zone=("endpoint_zone", "first") if "endpoint_zone" in recent.columns else ("dst_ip", "first"),
            cipher=("cipher_profile", "first") if "cipher_profile" in recent.columns else ("protocol", "first"),
        )
    )

    # Prioritize High-Risk & VPN flows, limit to top 12 cleanest connections
    priority_map = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    grouped["prio"] = grouped["threat_level"].map(lambda x: priority_map.get(str(x).upper(), 2))
    grouped = grouped.sort_values(["prio", "packets"], ascending=[True, False]).head(12)

    src_nodes = sorted(grouped["src_ip"].unique().tolist())[:5]
    grouped = grouped[grouped["src_ip"].isin(src_nodes)]

    # Build destination metadata (use distinct key suffix if an IP appears as both source & destination)
    dst_meta: Dict[str, Dict[str, Any]] = {}
    for _, r in grouped.iterrows():
        s_ip = str(r["src_ip"])
        d_ip = str(r["dst_ip"])
        dst_key = f"{d_ip} (Peer)" if d_ip in src_nodes else d_ip

        is_blk = d_ip in blocked or s_ip in blocked
        th = str(r["threat_level"]).upper()
        vpn = int(r["is_vpn"] or 0) == 1

        if is_blk or th == "HIGH":
            cat, rank, col = "High-Risk / Quarantined", 0, "#EF4444"
        elif vpn:
            cat, rank, col = "Encrypted VPN Tunnel", 1, "#A855F7"
        else:
            cat, rank, col = "Verified Encrypted Flow", 2, "#10B981"

        if dst_key not in dst_meta or rank < dst_meta[dst_key]["rank"]:
            dst_meta[dst_key] = {
                "raw_ip": d_ip,
                "cat": cat,
                "rank": rank,
                "color": col,
                "zone": r["zone"],
                "cipher": r["cipher"],
                "packets": int(r["packets"]),
                "bytes": int(r["bytes_total"]),
                "status": "QUARANTINED" if is_blk else th,
            }

    dst_keys = sorted(dst_meta.keys(), key=lambda k: (dst_meta[k]["rank"], k))[:10]

    # Symmetric 3-Column Coordinates
    pos: Dict[str, Tuple[float, float]] = {"AEGIS_AI_HUB": (0.0, 0.0)}

    def _spread_y(count: int, span: float = 0.78) -> List[float]:
        if count <= 1:
            return [0.0]
        step = (2 * span) / (count - 1)
        return [span - i * step for i in range(count)]

    for ip, y_val in zip(src_nodes, _spread_y(len(src_nodes), 0.65)):
        pos[f"SRC::{ip}"] = (-0.82, y_val)

    for d_key, y_val in zip(dst_keys, _spread_y(len(dst_keys), 0.82)):
        pos[f"DST::{d_key}"] = (0.82, y_val)

    # Draw Tier Guide Labels
    for x_pos, title_txt in [
        (-0.82, "INTERNAL ENDPOINTS"),
        (0.0, "ZERO-DECRYPTION ENGINE"),
        (0.82, "EXTERNAL DESTINATIONS"),
    ]:
        fig.add_annotation(
            x=x_pos,
            y=1.03,
            text=f"<b>{title_txt}</b>",
            showarrow=False,
            font=dict(color="#64748B", size=10),
        )

    # Draw Smooth Curves: Source -> AI Hub -> Destination
    curve_buckets: Dict[str, Dict[str, Any]] = {
        "High-Risk / Quarantined": {"x": [], "y": [], "color": "#EF4444", "width": 2.3},
        "Encrypted VPN Tunnel": {"x": [], "y": [], "color": "#A855F7", "width": 2.0},
        "Verified Encrypted Flow": {"x": [], "y": [], "color": "#0EA5E9", "width": 1.5},
    }

    drawn_left: Set[Tuple[str, str]] = set()
    for _, r in grouped.iterrows():
        s_ip = str(r["src_ip"])
        d_ip = str(r["dst_ip"])
        dst_key = f"{d_ip} (Peer)" if d_ip in src_nodes else d_ip

        src_coord_key = f"SRC::{s_ip}"
        dst_coord_key = f"DST::{dst_key}"
        if src_coord_key not in pos or dst_coord_key not in pos or dst_key not in dst_meta:
            continue

        cat = dst_meta[dst_key]["cat"]

        if (s_ip, cat) not in drawn_left:
            lx, ly = _bezier_curve(pos[src_coord_key][0], pos[src_coord_key][1], 0.0, 0.0)
            curve_buckets[cat]["x"].extend(lx + [None])
            curve_buckets[cat]["y"].extend(ly + [None])
            drawn_left.add((s_ip, cat))

        rx, ry = _bezier_curve(0.0, 0.0, pos[dst_coord_key][0], pos[dst_coord_key][1])
        curve_buckets[cat]["x"].extend(rx + [None])
        curve_buckets[cat]["y"].extend(ry + [None])

    for label, style in curve_buckets.items():
        if style["x"]:
            fig.add_trace(
                go.Scatter(
                    x=style["x"],
                    y=style["y"],
                    mode="lines",
                    name=label,
                    line=dict(color=style["color"], width=style["width"]),
                    opacity=0.82,
                    hoverinfo="none",
                )
            )

    # Render Nodes with Outer Neon Halo Ring
    node_x, node_y, node_colors, node_sizes, node_labels, node_hovers, text_positions = (
        [], [], [], [], [], [], []
    )

    # 1. Source Nodes (Left)
    for s_ip in src_nodes:
        sx, sy = pos[f"SRC::{s_ip}"]
        node_x.append(sx)
        node_y.append(sy)
        node_colors.append("#38BDF8")
        node_sizes.append(16)
        node_labels.append(f"Host .{s_ip.split('.')[-1]}")
        node_hovers.append(f"<b>Internal Host:</b> {s_ip}<br><b>Zone:</b> Local Trusted LAN")
        text_positions.append("middle left")

    # 2. Central AEGIS AI Hub
    node_x.append(0.0)
    node_y.append(0.0)
    node_colors.append("#0EA5E9")
    node_sizes.append(28)
    node_labels.append("AEGIS AI CORE")
    node_hovers.append("<b>AEGIS-VPN AI Engine</b><br>XGBoost + Isolation Forest<br>Zero-Decryption Inspection")
    text_positions.append("bottom center")

    # 3. Destination Nodes (Right)
    for d_key in dst_keys:
        meta = dst_meta[d_key]
        dx, dy = pos[f"DST::{d_key}"]
        node_x.append(dx)
        node_y.append(dy)
        node_colors.append(meta["color"])
        node_sizes.append(15)
        node_labels.append(d_key)
        node_hovers.append(
            f"<b>Destination:</b> {meta['raw_ip']}<br>"
            f"<b>Zone:</b> {meta['zone']}<br>"
            f"<b>Cipher:</b> {meta['cipher']}<br>"
            f"<b>Traffic:</b> {meta['packets']:,} pkts ({meta['bytes']:,} B)<br>"
            f"<b>Status:</b> {meta['status']}"
        )
        text_positions.append("middle right")

    # Outer Halo Glow Layer
    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers",
            showlegend=False,
            hoverinfo="none",
            marker=dict(size=[s + 12 for s in node_sizes], color=node_colors, opacity=0.20),
        )
    )

    # Solid Core Node Layer
    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            name="Endpoints",
            text=node_labels,
            textposition=text_positions,
            textfont=dict(color="#E2E8F0", size=11),
            hovertext=node_hovers,
            hoverinfo="text",
            marker=dict(
                size=node_sizes,
                color=node_colors,
                line=dict(width=2, color="#090E1A"),
            ),
        )
    )

    fig.update_layout(
        title=dict(
            text="Enterprise 3-Tier Network & Threat Topology",
            font=dict(size=14, color="#F8FAFC"),
        ),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15, 23, 42, 0.45)",
        height=420,
        margin=dict(l=20, r=20, t=46, b=16),
        showlegend=True,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.01,
            xanchor="right",
            x=1,
            font=dict(color="#CBD5E1", size=11),
        ),
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-1.22, 1.28]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-1.05, 1.15]),
    )
    return fig
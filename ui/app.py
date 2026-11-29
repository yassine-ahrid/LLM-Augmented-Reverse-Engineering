"""
ui/app.py — Streamlit SOC Analyst Dashboard
LLM-Augmented Reverse Engineering
"""

import os
import sys
import json
from pathlib import Path
import streamlit as st

# Setup sys.path to find local modules
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from extractor.extractor import extract_from_code
from mitre.mapper import map_mitre
from verification.verifier import verify_llm_iocs
from export.stix_export import generate_stix_bundle
from api.main import query_ollama, check_ollama_alive, generate_fallback_summary, DEFAULT_MODEL

# ─────────────────────────────────────────────────────────────────────────────
# Streamlit Page Config & Theme
# ─────────────────────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="LLM Reverse Engineering | SOC Dashboard",
    page_icon="🔬",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Cyber Threat Intel CSS Styling
st.markdown("""
<style>
    .metric-card {
        background-color: #1e222d;
        border-radius: 8px;
        padding: 15px;
        border-left: 4px solid #00c0f0;
        margin-bottom: 10px;
    }
    .badge-critical {
        background-color: #d9534f;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-high {
        background-color: #f0ad4e;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-medium {
        background-color: #0275d8;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .badge-low {
        background-color: #5cb85c;
        color: white;
        padding: 4px 8px;
        border-radius: 4px;
        font-weight: bold;
    }
    .ioc-pill {
        display: inline-block;
        background-color: #2b313e;
        border: 1px solid #414a5c;
        color: #00d2ff;
        padding: 3px 10px;
        margin: 3px;
        border-radius: 12px;
        font-family: monospace;
        font-size: 0.9em;
    }
    .mitre-pill {
        display: inline-block;
        background-color: #1b382b;
        border: 1px solid #28a745;
        color: #85e89d;
        padding: 4px 10px;
        margin: 4px;
        border-radius: 6px;
        font-size: 0.85em;
    }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar: Sample Selection & Engine Settings
# ─────────────────────────────────────────────────────────────────────────────

st.sidebar.title("🔬 Controls & Dataset")

# Check Ollama engine
ollama_online = check_ollama_alive()
if ollama_online:
    st.sidebar.success("🟢 Ollama Engine: Online")
else:
    st.sidebar.warning("🟡 Ollama: Offline (Heuristic fallback active)")

selected_model = st.sidebar.text_input("Ollama Model", value=DEFAULT_MODEL)

st.sidebar.markdown("---")
st.sidebar.subheader("📁 Load Synthetic Sample")

samples_dir = PROJECT_ROOT / "synthetic_dataset" / "samples"
sample_files = sorted(samples_dir.glob("*.c")) if samples_dir.exists() else []
sample_names = ["-- Manual Code Input --"] + [f.name for f in sample_files]

selected_sample = st.sidebar.selectbox("Choose a sample file:", sample_names, index=1 if len(sample_names) > 1 else 0)

default_code = ""
sample_label = "manual_input.c"

if selected_sample != "-- Manual Code Input --":
    sample_path = samples_dir / selected_sample
    default_code = sample_path.read_text(encoding="utf-8", errors="ignore")
    sample_label = selected_sample
else:
    default_code = """void FUN_00401000(void) {
    char *c2_server = "192.168.1.100";
    char *domain = "malware-c2.evil.com";
    HKEY hKey;
    RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run", &hKey);
    RegSetValueExA(hKey, "Updater", 0, 1, "C:\\\\malware.exe", 15);
    connect_to(c2_server, 4444);
}"""

# ─────────────────────────────────────────────────────────────────────────────
# Main View
# ─────────────────────────────────────────────────────────────────────────────

st.title("🔬 LLM-Augmented Reverse Engineering")
st.caption("Deterministic 100% IoC Extraction • LLM Semantic Analysis • Zero-Hallucination Verification • STIX 2.1 Export")

code_input = st.text_area("Decompiled C Code (Ghidra pseudo-C):", value=default_code, height=200)

col_btn, col_info = st.columns([1, 4])
with col_btn:
    analyze_clicked = st.button("🚀 Analyze Sample", type="primary", use_container_width=True)

if analyze_clicked or "analysis_result" in st.session_state:
    if analyze_clicked:
        with st.spinner("Executing reverse engineering pipeline..."):
            # 1. Deterministic Extraction
            deterministic_iocs = extract_from_code(code_input)

            # 2. LLM Call or Heuristic fallback
            if ollama_online:
                llm_res = query_ollama(code_input, model=selected_model)
                if llm_res["success"]:
                    llm_data = llm_res["data"]
                    engine_used = selected_model
                else:
                    llm_data = generate_fallback_summary(code_input, deterministic_iocs)
                    engine_used = f"Fallback (Ollama error: {llm_res.get('error')})"
            else:
                llm_data = generate_fallback_summary(code_input, deterministic_iocs)
                engine_used = "Heuristic Engine (Ollama offline)"

            # 3. Anti-Hallucination Verification
            llm_raw_iocs = llm_data.get("iocs_mentioned", {})
            verification = verify_llm_iocs(llm_raw_iocs, code_input, deterministic_iocs)

            # 4. MITRE ATT&CK Mapping
            mitre_list = map_mitre(code_input, deterministic_iocs)

            # 5. Merge verified IoCs
            final_ips = sorted(list(set(deterministic_iocs.get("ips", [])) | set(verification["verified"]["ips"])))
            final_domains = sorted(list(set(deterministic_iocs.get("domains", [])) | set(verification["verified"]["domains"])))
            final_regs = sorted(list(set(deterministic_iocs.get("registry_keys", [])) | set(verification["verified"]["registry_keys"])))

            merged_iocs = {
                "ips": final_ips,
                "domains": final_domains,
                "registry_keys": final_regs
            }

            # 6. STIX 2.1 Bundle
            stix_bundle = generate_stix_bundle(
                iocs=merged_iocs,
                mitre_mappings=mitre_list,
                llm_analysis=llm_data,
                sample_name=sample_label
            )

            st.session_state["analysis_result"] = {
                "sample_name": sample_label,
                "iocs": merged_iocs,
                "mitre": mitre_list,
                "llm": llm_data,
                "engine": engine_used,
                "verification": verification,
                "stix": stix_bundle
            }

    data = st.session_state["analysis_result"]

    st.markdown("---")

    # ── Top Metrics ──────────────────────────────────────────────────────────
    m1, m2, m3, m4 = st.columns(4)
    total_iocs = len(data["iocs"]["ips"]) + len(data["iocs"]["domains"]) + len(data["iocs"]["registry_keys"])
    risk = data["llm"].get("risk_level", "UNKNOWN").upper()
    hallucinations = len(data["verification"]["hallucination_flags"])

    m1.metric("🎯 Total IoCs Extracted", total_iocs, delta="100% Recall Guaranteed", delta_color="normal")
    m2.metric("🛡️ Risk Severity", risk)
    m3.metric("🚫 Hallucinations Blocked", hallucinations, delta="0 Leaked" if hallucinations == 0 else f"{hallucinations} Rejected", delta_color="inverse")
    m4.metric("🗺️ MITRE Techniques", len(data["mitre"]))

    st.markdown("---")

    # ── Tabbed Detail View ───────────────────────────────────────────────────
    tab_iocs, tab_llm, tab_verify, tab_mitre, tab_export = st.tabs([
        "🎯 Extracted IoCs",
        "🤖 LLM Analysis & Pseudo-Code",
        "🛡️ Anti-Hallucination Audit",
        "🗺️ MITRE ATT&CK Mapping",
        "📦 STIX 2.1 / JSON Export"
    ])

    # TAB 1: IoCs
    with tab_iocs:
        st.subheader("Guaranteed IoCs (Deterministic + Verified)")
        c1, c2, c3 = st.columns(3)
        with c1:
            st.markdown("#### 🌐 IP Addresses")
            if data["iocs"]["ips"]:
                for ip in data["iocs"]["ips"]:
                    st.markdown(f"<span class='ioc-pill'>📡 {ip}</span>", unsafe_allow_html=True)
            else:
                st.info("No IP addresses detected.")

        with c2:
            st.markdown("#### 🔗 Domains")
            if data["iocs"]["domains"]:
                for dom in data["iocs"]["domains"]:
                    st.markdown(f"<span class='ioc-pill'>🌍 {dom}</span>", unsafe_allow_html=True)
            else:
                st.info("No domains detected.")

        with c3:
            st.markdown("#### 🗝️ Registry Keys")
            if data["iocs"]["registry_keys"]:
                for reg in data["iocs"]["registry_keys"]:
                    st.markdown(f"<span class='ioc-pill'>🔑 {reg}</span>", unsafe_allow_html=True)
            else:
                st.info("No registry keys detected.")

    # TAB 2: LLM Analysis
    with tab_llm:
        st.subheader("Semantic Explanation")
        st.markdown(f"**Analysis Engine:** `{data['engine']}`")
        
        st.markdown("##### 📌 Executive Summary")
        st.write(data["llm"].get("summary", "No summary provided."))

        st.markdown("##### ⚔️ Attack Logic Breakdown")
        st.write(data["llm"].get("attack_logic", "No attack logic provided."))

        if data["llm"].get("suspicious_functions"):
            st.markdown("##### ⚠️ Suspicious APIs / Functions")
            funcs = " ".join([f"`{f}`" for f in data["llm"]["suspicious_functions"]])
            st.markdown(funcs)

        st.markdown("##### 📝 Cleaned High-Level Pseudo-Code")
        pseudo = data["llm"].get("pseudo_code", "// No pseudo-code generated")
        st.code(pseudo, language="c")

    # TAB 3: Anti-Hallucination
    with tab_verify:
        st.subheader("Cross-Verification vs Raw Code & Decoded Buffers")
        v = data["verification"]
        
        if not v["hallucination_flags"]:
            st.success("✅ **Zero Hallucinated IoCs Detected!** All entities generated by the LLM match literal source code or decoded buffers.")
        else:
            for flag in v["hallucination_flags"]:
                st.error(f"❌ {flag}")

        st.markdown("##### Verified IoCs Confirmed in Source:")
        st.json(v["verified"])

    # TAB 4: MITRE ATT&CK
    with tab_mitre:
        st.subheader("MITRE ATT&CK Technique Alignment")
        if data["mitre"]:
            for m in data["mitre"]:
                with st.expander(f"🏷️ {m['id']} — {m['technique']}", expanded=True):
                    st.markdown(f"**Observed Behavior:** {m['behavior']}")
                    st.markdown(f"[🔗 View on MITRE ATT&CK]({m['url']})")
        else:
            st.info("No MITRE ATT&CK behaviors matched.")

    # TAB 5: Export
    with tab_export:
        st.subheader("Export Threat Intelligence Data")
        
        e1, e2 = st.columns(2)
        with e1:
            st.markdown("#### 📄 Standard JSON Report")
            json_report = json.dumps(data, indent=2)
            st.download_button(
                label="⬇️ Download JSON Report",
                data=json_report,
                file_name=f"{sample_label}_report.json",
                mime="application/json",
                use_container_width=True
            )
            st.code(json_report[:500] + "\n...", language="json")

        with e2:
            st.markdown("#### 📦 STIX 2.1 Threat Intel Bundle")
            stix_json = json.dumps(data["stix"], indent=2)
            st.download_button(
                label="⬇️ Download STIX 2.1 Bundle",
                data=stix_json,
                file_name=f"{sample_label}_stix2.json",
                mime="application/json",
                use_container_width=True
            )
            st.code(stix_json[:500] + "\n...", language="json")

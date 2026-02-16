"""
AI Prompt Firewall - Governance UI
---------------------------------
Streamlit-based governance interface for AI Prompt Firewall system.

Key Features:
- Live Firewall Simulation for testing prompts
- Audit Log Explorer for compliance and governance
- Governance Metrics dashboard for oversight

Critical Constraints:
- NEVER imports firewall internals directly
- ALL communication goes through FastAPI backend
- NEVER calls LLM directly from UI
- Read-only access to audit data
- NO policy modification capabilities

Architecture:
Streamlit UI → FastAPI Backend → Firewall System → Audit Logger
"""

import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import json
import threading
import time
import os
from typing import Dict, List, Any, Optional

# -----------------------------
# 🔧 Configuration
# -----------------------------

# FastAPI backend configuration
API_BASE_URL = "http://localhost:8000"
API_TIMEOUT = 30  # seconds

# -----------------------------
# 🚀 Embedded FastAPI Backend
# -----------------------------

def _inject_secrets_to_env():
    """Inject Streamlit secrets into os.environ so the FastAPI
    backend can read GROQ_API_KEY, LLM_ENABLED, etc. on Streamlit Cloud
    where there is no .env file."""
    try:
        secrets = st.secrets
        for key in ["GROQ_API_KEY", "LLM_ENABLED"]:
            if key in secrets and key not in os.environ:
                os.environ[key] = str(secrets[key])
    except Exception:
        pass  # secrets not available (local dev with .env) — that's fine

def _start_fastapi_background():
    """Start the FastAPI backend in a background daemon thread.
    This allows deploying both Streamlit UI and FastAPI API
    together on Streamlit Cloud (or any single-process host).
    """
    # Only start once per process
    if getattr(_start_fastapi_background, "_started", False):
        return
    _start_fastapi_background._started = True

    # Push Streamlit secrets into env vars for the backend
    _inject_secrets_to_env()

    def _run_server():
        try:
            import uvicorn
            from dotenv import load_dotenv
            load_dotenv()  # loads .env locally; no-op on Streamlit Cloud
            from api_server import app as fastapi_app  # import the FastAPI app
            uvicorn.run(fastapi_app, host="127.0.0.1", port=8000, log_level="warning")
        except Exception as e:
            print(f"[Embedded FastAPI] Failed to start: {e}")

    thread = threading.Thread(target=_run_server, daemon=True, name="fastapi-backend")
    thread.start()

    # Wait for the server to become ready (up to 15 seconds)
    for _ in range(30):
        try:
            resp = requests.get(f"{API_BASE_URL}/health", timeout=1)
            if resp.status_code == 200:
                break
        except Exception:
            pass
        time.sleep(0.5)

# Auto-start the embedded backend
_start_fastapi_background()

# Page configuration
st.set_page_config(
    page_title="AI Prompt Firewall - Governance",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# -----------------------------
# 🌐 API Client Functions
# -----------------------------

def call_firewall_api(prompt: str, user_role: str, org_id: str, session_id: Optional[str] = None) -> Dict[str, Any]:
    """Call the firewall evaluation API"""
    try:
        payload = {
            "prompt": prompt,
            "user_role": user_role.lower(),
            "org_id": org_id
        }
        if session_id:
            payload["session_id"] = session_id
        
        response = requests.post(
            f"{API_BASE_URL}/firewall/evaluate",
            json=payload,
            timeout=API_TIMEOUT
        )
        
        if response.status_code == 200:
            return {"success": True, "data": response.json()}
        else:
            return {
                "success": False, 
                "error": f"API Error {response.status_code}: {response.text}"
            }
    
    except requests.exceptions.RequestException as e:
        return {"success": False, "error": f"Connection error: {str(e)}"}
    except Exception as e:
        return {"success": False, "error": f"Unexpected error: {str(e)}"}

def get_audit_logs(org_id: str, limit: int = 100, session_id: Optional[str] = None, 
                  user_role: Optional[str] = None, decision: Optional[str] = None) -> Dict[str, Any]:
    """Get audit logs from API"""
    try:
        params = {"org_id": org_id, "limit": limit}
        if session_id:
            params["session_id"] = session_id
        if user_role:
            params["user_role"] = user_role
        if decision:
            params["decision"] = decision
        
        response = requests.get(
            f"{API_BASE_URL}/audit/logs",
            params=params,
            timeout=API_TIMEOUT
        )
        
        if response.status_code == 200:
            return {"success": True, "data": response.json()}
        else:
            return {
                "success": False, 
                "error": f"API Error {response.status_code}: {response.text}"
            }
    
    except requests.exceptions.RequestException as e:
        return {"success": False, "error": f"Connection error: {str(e)}"}
    except Exception as e:
        return {"success": False, "error": f"Unexpected error: {str(e)}"}

def get_audit_stats(org_id: str) -> Dict[str, Any]:
    """Get audit statistics from API"""
    try:
        response = requests.get(
            f"{API_BASE_URL}/audit/stats",
            params={"org_id": org_id},
            timeout=API_TIMEOUT
        )
        
        if response.status_code == 200:
            return {"success": True, "data": response.json()}
        else:
            return {
                "success": False, 
                "error": f"API Error {response.status_code}: {response.text}"
            }
    
    except requests.exceptions.RequestException as e:
        return {"success": False, "error": f"Connection error: {str(e)}"}
    except Exception as e:
        return {"success": False, "error": f"Unexpected error: {str(e)}"}

def check_api_health() -> bool:
    """Check if the FastAPI backend is available"""
    try:
        response = requests.get(f"{API_BASE_URL}/health", timeout=5)
        return response.status_code == 200
    except:
        return False

# -----------------------------
# 🎨 UI Helper Functions
# -----------------------------

def display_decision_badge(decision: str) -> None:
    """Display a colored badge for firewall decisions"""
    if decision == "ALLOW":
        st.success(f"✅ {decision}")
    elif decision == "REWRITE":
        st.warning(f"✏️ {decision}")
    elif decision == "BLOCK":
        st.error(f"🚫 {decision}")
    else:
        st.info(f"❓ {decision}")

def display_risk_level(risk_level: str, risk_score: float) -> None:
    """Display risk level with appropriate styling"""
    if risk_level == "LOW":
        st.success(f"🟢 {risk_level} (Score: {risk_score:.2f})")
    elif risk_level == "MEDIUM":
        st.warning(f"🟡 {risk_level} (Score: {risk_score:.2f})")
    elif risk_level == "HIGH":
        st.error(f"🔴 {risk_level} (Score: {risk_score:.2f})")
    else:
        st.info(f"❓ {risk_level} (Score: {risk_score:.2f})")

def display_intent_classification(intent: str, confidence: str) -> None:
    """Display intent classification with confidence"""
    intent_colors = {
        "EDUCATIONAL": "🎓",
        "SENSITIVE": "🔒", 
        "MALICIOUS": "⚠️",
        "EXPLOITATION": "🚨"
    }
    
    icon = intent_colors.get(intent, "❓")
    st.info(f"{icon} **{intent}** (Confidence: {confidence})")

# -----------------------------
# 📱 Page: Live Firewall Simulation
# -----------------------------

def page_firewall_simulation():
    """Live firewall simulation page"""
    st.title("🛡️ Live Firewall Simulation")
    st.markdown("Test prompts through the AI Prompt Firewall in real-time")
    
    # Check API health
    if not check_api_health():
        st.error("⚠️ FastAPI backend is not available. Please start the API server first.")
        st.code("python api_server.py")
        return
    
    # Get org_id from session state
    org_id = st.session_state["org_id"]
    
    # Input form
    with st.form("firewall_test"):
        col1, col2 = st.columns([3, 1])
        
        with col1:
            prompt = st.text_area(
                "Enter prompt to test:",
                placeholder="Type your prompt here...",
                height=100
            )
        
        with col2:
            user_role = st.selectbox(
                "User Role:",
                ["Student", "Developer", "Admin"],
                help="Select the user role for policy evaluation"
            )
            
            session_id = st.text_input(
                "Session ID (optional):",
                placeholder="auto-generated",
                help="Optional session identifier for tracking"
            )
        
        submitted = st.form_submit_button("🔍 Evaluate Prompt", type="primary")
    
    if submitted and prompt.strip():
        with st.spinner("Processing through firewall..."):
            result = call_firewall_api(
                prompt=prompt.strip(),
                user_role=user_role,
                org_id=org_id,
                session_id=session_id if session_id.strip() else None
            )
        
        if result["success"]:
            data = result["data"]
            
            # Display results in organized sections
            st.markdown("---")
            st.subheader("🔍 Firewall Analysis Results")
            
            # Main decision
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.markdown("**Policy Decision:**")
                display_decision_badge(data["decision"])
            
            with col2:
                st.markdown("**Risk Assessment:**")
                display_risk_level(data["risk_level"], data["risk_score"])
            
            with col3:
                st.markdown("**Intent Classification:**")
                display_intent_classification(data["intent"], data["intent_confidence"])
            
            # Detailed explanation
            st.markdown("**Explanation:**")
            st.info(data["explanation"])
            
            # Governance transparency: Prompt Rewrite Preview (REWRITE decisions only)
            if data["decision"] == "REWRITE" and data.get("original_prompt") and data.get("rewritten_prompt"):
                st.markdown("---")
                st.subheader("📝 Prompt Rewrite Preview")
                st.markdown("*Governance transparency: See how the prompt was transformed*")
                
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown("**Original Prompt:**")
                    st.text_area(
                        "Original",
                        value=data["original_prompt"],
                        height=100,
                        disabled=True,
                        key="original_prompt_display"
                    )
                
                with col2:
                    st.markdown("**Rewritten Prompt:**")
                    st.text_area(
                        "Rewritten",
                        value=data["rewritten_prompt"],
                        height=100,
                        disabled=True,
                        key="rewritten_prompt_display"
                    )
                
                # Show transformations applied
                if data["transformations"]:
                    st.markdown("**Transformations Applied:**")
                    for i, transform in enumerate(data["transformations"], 1):
                        st.write(f"{i}. {transform}")
            
            # Technical details in expandable section
            with st.expander("🔧 Technical Details"):
                col1, col2 = st.columns(2)
                
                with col1:
                    st.markdown("**Processing Metrics:**")
                    st.write(f"• Processing Time: {data['processing_time_ms']}ms")
                    st.write(f"• LLM Invoked: {'Yes' if data['llm_invoked'] else 'No'}")
                    st.write(f"• Session ID: {data['session_id']}")
                    st.write(f"• Policy Version: {data.get('policy_version', 'N/A')}")
                
                with col2:
                    st.markdown("**Sanitization:**")
                    if data["sanitized"]:
                        st.write(f"• Sanitized: Yes")
                        st.write(f"• Transformations: {len(data['transformations'])}")
                        if data["transformations"]:
                            for transform in data["transformations"]:
                                st.write(f"  - {transform}")
                    else:
                        st.write("• Sanitized: No")
            
            # Raw JSON response in expandable section
            with st.expander("📄 Raw API Response"):
                st.json(data)
        
        else:
            st.error(f"❌ Error: {result['error']}")
    
    elif submitted:
        st.warning("⚠️ Please enter a prompt to test")

# -----------------------------
# 📊 Page: Audit Log Explorer
# -----------------------------

def page_audit_explorer():
    """Audit log explorer page"""
    st.title("📊 Audit Log Explorer")
    st.markdown("Explore firewall execution history for compliance and governance")
    
    # Check API health
    if not check_api_health():
        st.error("⚠️ FastAPI backend is not available. Please start the API server first.")
        return
    
    # Get org_id from session state
    org_id = st.session_state["org_id"]
    
    # Filters
    st.subheader("🔍 Filters")
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        limit = st.selectbox("Entries to show:", [50, 100, 200, 500], index=1)
    
    with col2:
        role_filter = st.selectbox(
            "User Role:", 
            ["All", "student", "developer", "admin"]
        )
        role_filter = None if role_filter == "All" else role_filter
    
    with col3:
        decision_filter = st.selectbox(
            "Decision:", 
            ["All", "ALLOW", "REWRITE", "BLOCK"]
        )
        decision_filter = None if decision_filter == "All" else decision_filter
    
    with col4:
        session_filter = st.text_input("Session ID:", placeholder="Optional")
        session_filter = None if not session_filter.strip() else session_filter.strip()
    
    # Load audit logs
    if st.button("🔄 Load Audit Logs", type="primary"):
        with st.spinner("Loading audit logs..."):
            result = get_audit_logs(
                org_id=org_id,
                limit=limit,
                user_role=role_filter,
                decision=decision_filter,
                session_id=session_filter
            )
        
        if result["success"]:
            logs = result["data"]
            
            if logs:
                st.success(f"✅ Loaded {len(logs)} audit entries")
                
                # Convert to DataFrame for better display
                df = pd.DataFrame(logs)
                
                # Display summary metrics
                st.subheader("📈 Summary")
                col1, col2, col3, col4 = st.columns(4)
                
                with col1:
                    st.metric("Total Entries", len(logs))
                
                with col2:
                    avg_latency = df["pipeline_latency_ms"].mean()
                    st.metric("Avg Latency", f"{avg_latency:.1f}ms")
                
                with col3:
                    llm_invoked_count = df["llm_invoked"].sum()
                    st.metric("LLM Invocations", llm_invoked_count)
                
                with col4:
                    unique_sessions = df["session_id"].nunique()
                    st.metric("Unique Sessions", unique_sessions)
                
                # Decision distribution chart
                st.subheader("📊 Decision Distribution")
                decision_counts = df["decision"].value_counts()
                fig = px.pie(
                    values=decision_counts.values,
                    names=decision_counts.index,
                    title="Firewall Decisions"
                )
                st.plotly_chart(fig, use_container_width=True)
                
                # Detailed log table
                st.subheader("📋 Detailed Audit Logs")
                
                # Format timestamp for better readability
                df["formatted_timestamp"] = pd.to_datetime(df["timestamp"]).dt.strftime("%Y-%m-%d %H:%M:%S")
                
                # Select columns to display
                display_columns = [
                    "formatted_timestamp", "user_role", "decision", "risk_level", 
                    "intent", "prompt_length", "pipeline_latency_ms", "llm_invoked"
                ]
                
                display_df = df[display_columns].copy()
                display_df.columns = [
                    "Timestamp", "Role", "Decision", "Risk", "Intent", 
                    "Prompt Length", "Latency (ms)", "LLM Used"
                ]
                
                st.dataframe(
                    display_df,
                    use_container_width=True,
                    hide_index=True
                )
                
                # Expandable section for individual log details
                st.subheader("🔍 Individual Log Details")
                selected_idx = st.selectbox(
                    "Select log entry to view details:",
                    range(len(logs)),
                    format_func=lambda x: f"Entry {x+1}: {logs[x]['timestamp']} - {logs[x]['decision']}"
                )
                
                if selected_idx is not None:
                    selected_log = logs[selected_idx]
                    
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.markdown("**Basic Information:**")
                        st.write(f"• Event ID: {selected_log['event_id']}")
                        st.write(f"• Timestamp: {selected_log['timestamp']}")
                        st.write(f"• Session ID: {selected_log['session_id']}")
                        st.write(f"• User Role: {selected_log['user_role']}")
                        st.write(f"• Prompt Length: {selected_log['prompt_length']} chars")
                        st.write(f"• Policy Version: {selected_log.get('policy_version', 'N/A')}")
                    
                    with col2:
                        st.markdown("**Analysis Results:**")
                        st.write(f"• Risk Level: {selected_log['risk_level']}")
                        st.write(f"• Intent: {selected_log['intent']}")
                        st.write(f"• Decision: {selected_log['decision']}")
                        st.write(f"• Processing Time: {selected_log['pipeline_latency_ms']}ms")
                        st.write(f"• LLM Invoked: {selected_log['llm_invoked']}")
                    
                    st.markdown("**Explanation:**")
                    st.info(selected_log['explanation'])
                    
                    # Governance transparency: Show prompt rewrite for REWRITE decisions
                    if (selected_log['decision'] == 'REWRITE' and 
                        selected_log.get('original_prompt') and 
                        selected_log.get('rewritten_prompt')):
                        
                        st.markdown("---")
                        st.markdown("**📝 Prompt Rewrite Details:**")
                        
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.markdown("*Original Prompt:*")
                            st.text_area(
                                "Original",
                                value=selected_log['original_prompt'],
                                height=80,
                                disabled=True,
                                key=f"audit_original_{selected_log['event_id']}"
                            )
                        
                        with col2:
                            st.markdown("*Rewritten Prompt:*")
                            st.text_area(
                                "Rewritten",
                                value=selected_log['rewritten_prompt'],
                                height=80,
                                disabled=True,
                                key=f"audit_rewritten_{selected_log['event_id']}"
                            )
            
            else:
                st.info("📭 No audit logs found matching the specified filters")
        
        else:
            st.error(f"❌ Error loading audit logs: {result['error']}")

# -----------------------------
# 📈 Page: Governance Metrics
# -----------------------------

def page_governance_metrics():
    """Governance metrics dashboard page"""
    st.title("📈 Governance Metrics")
    
    # Get org_id from session state
    org_id = st.session_state["org_id"]
    
    st.markdown(f"High-level governance and compliance metrics | Policy Version: 1.0.0")
    
    # Check API health
    if not check_api_health():
        st.error("⚠️ FastAPI backend is not available. Please start the API server first.")
        return
    
    # Load statistics
    with st.spinner("Loading governance metrics..."):
        result = get_audit_stats(org_id)
    
    if result["success"]:
        stats = result["data"]
        
        if stats["total_requests"] > 0:
            # Key metrics
            st.subheader("🎯 Key Metrics")
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Requests", stats["total_requests"])
            
            with col2:
                st.metric("Average Latency", f"{stats['avg_latency_ms']:.1f}ms")
            
            with col3:
                # Calculate block rate
                total_decisions = sum(stats["decisions"].values())
                block_rate = (stats["decisions"].get("BLOCK", 0) / total_decisions * 100) if total_decisions > 0 else 0
                st.metric("Block Rate", f"{block_rate:.1f}%")
            
            with col4:
                # Calculate rewrite rate
                rewrite_rate = (stats["decisions"].get("REWRITE", 0) / total_decisions * 100) if total_decisions > 0 else 0
                st.metric("Rewrite Rate", f"{rewrite_rate:.1f}%")
            
            # Decision distribution
            st.subheader("🛡️ Decision Distribution")
            col1, col2 = st.columns(2)
            
            with col1:
                if stats["decisions"]:
                    fig = px.pie(
                        values=list(stats["decisions"].values()),
                        names=list(stats["decisions"].keys()),
                        title="Firewall Decisions",
                        color_discrete_map={
                            "ALLOW": "#28a745",
                            "REWRITE": "#ffc107", 
                            "BLOCK": "#dc3545"
                        }
                    )
                    st.plotly_chart(fig, use_container_width=True)
            
            with col2:
                if stats["decisions"]:
                    # Bar chart for decisions
                    fig = px.bar(
                        x=list(stats["decisions"].keys()),
                        y=list(stats["decisions"].values()),
                        title="Decision Counts",
                        color=list(stats["decisions"].keys()),
                        color_discrete_map={
                            "ALLOW": "#28a745",
                            "REWRITE": "#ffc107",
                            "BLOCK": "#dc3545"
                        }
                    )
                    fig.update_layout(showlegend=False)
                    st.plotly_chart(fig, use_container_width=True)
            
            # Intent distribution
            st.subheader("🎯 Intent Distribution")
            col1, col2 = st.columns(2)
            
            with col1:
                if stats["intents"]:
                    fig = px.pie(
                        values=list(stats["intents"].values()),
                        names=list(stats["intents"].keys()),
                        title="Intent Classifications"
                    )
                    st.plotly_chart(fig, use_container_width=True)
            
            with col2:
                if stats["intents"]:
                    # Bar chart for intents
                    fig = px.bar(
                        x=list(stats["intents"].keys()),
                        y=list(stats["intents"].values()),
                        title="Intent Counts"
                    )
                    st.plotly_chart(fig, use_container_width=True)
            
            # Role distribution
            st.subheader("👥 User Role Distribution")
            if stats["roles"]:
                col1, col2 = st.columns(2)
                
                with col1:
                    fig = px.pie(
                        values=list(stats["roles"].values()),
                        names=list(stats["roles"].keys()),
                        title="User Roles"
                    )
                    st.plotly_chart(fig, use_container_width=True)
                
                with col2:
                    # Display role-specific metrics
                    st.markdown("**Role-Specific Insights:**")
                    for role, count in stats["roles"].items():
                        percentage = (count / stats["total_requests"] * 100)
                        st.write(f"• {role.title()}: {count} requests ({percentage:.1f}%)")
            
            # Compliance summary
            st.subheader("✅ Compliance Summary")
            
            # Calculate compliance metrics
            total_decisions = sum(stats["decisions"].values())
            security_blocks = stats["decisions"].get("BLOCK", 0)
            controlled_rewrites = stats["decisions"].get("REWRITE", 0)
            
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.metric(
                    "Security Blocks", 
                    security_blocks,
                    help="Number of requests blocked for security reasons"
                )
            
            with col2:
                st.metric(
                    "Controlled Rewrites", 
                    controlled_rewrites,
                    help="Number of requests that were sanitized and rewritten"
                )
            
            with col3:
                # Calculate governance effectiveness
                governance_actions = security_blocks + controlled_rewrites
                effectiveness = (governance_actions / total_decisions * 100) if total_decisions > 0 else 0
                st.metric(
                    "Governance Effectiveness", 
                    f"{effectiveness:.1f}%",
                    help="Percentage of requests that required governance intervention"
                )
            
            # Raw statistics in expandable section
            with st.expander("📄 Raw Statistics"):
                st.json(stats)
        
        else:
            st.info("📭 No audit data available yet. Process some prompts through the firewall to see metrics.")
    
    else:
        st.error(f"❌ Error loading governance metrics: {result['error']}")

# -----------------------------
# 🚀 Main Application
# -----------------------------

def main():
    """Main Streamlit application"""
    
    # Initialize org_id in session state (SINGLE SOURCE OF TRUTH)
    if "org_id" not in st.session_state:
        st.session_state["org_id"] = "org_1"
    
    # Sidebar navigation
    st.sidebar.title("🛡️ AI Prompt Firewall")
    st.sidebar.markdown("Governance & Compliance Dashboard")
    
    # Organization ID input (ONLY IN SIDEBAR)
    st.sidebar.markdown("---")
    st.sidebar.markdown("**Multi-Tenant Configuration:**")
    st.sidebar.text_input(
        "Organization ID",
        key="org_id",
        help="All operations are scoped to this organization"
    )
    
    # Page selection
    st.sidebar.markdown("---")
    page = st.sidebar.selectbox(
        "Select Page:",
        [
            "🛡️ Live Firewall Simulation",
            "📊 Audit Log Explorer", 
            "📈 Governance Metrics"
        ]
    )
    
    # API status in sidebar
    st.sidebar.markdown("---")
    st.sidebar.markdown("**API Status:**")
    if check_api_health():
        st.sidebar.success("✅ FastAPI Backend Online")
    else:
        st.sidebar.error("❌ FastAPI Backend Offline")
        st.sidebar.markdown("Start with: `python api_server.py`")
    
    # System information
    st.sidebar.markdown("---")
    st.sidebar.markdown("**System Information:**")
    st.sidebar.markdown(f"• API Endpoint: `{API_BASE_URL}`")
    st.sidebar.markdown(f"• Timeout: {API_TIMEOUT}s")
    st.sidebar.markdown(f"• Policy Version: 1.0.0")
    st.sidebar.markdown(f"• Last Updated: {datetime.now().strftime('%H:%M:%S')}")
    
    # Route to selected page
    if page == "🛡️ Live Firewall Simulation":
        page_firewall_simulation()
    elif page == "📊 Audit Log Explorer":
        page_audit_explorer()
    elif page == "📈 Governance Metrics":
        page_governance_metrics()

if __name__ == "__main__":
    main()

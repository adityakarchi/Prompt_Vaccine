"""
FastAPI Backend for AI Prompt Firewall
--------------------------------------
Production-grade API boundary for firewall and audit services.

Key Requirements:
- Single interface to firewall system
- Read-only audit data exposure
- No UI logic (pure API)
- Proper error handling and validation
- Industry-standard REST endpoints

Critical Constraints:
- NEVER modifies firewall logic
- NEVER makes policy decisions
- NEVER calls LLM directly
- All firewall access goes through firewall_controller
- Audit data is read-only
"""

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import uvicorn
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from src.firewall_controller import FirewallController
from src.audit_logger import get_audit_logger
from src.data_models import UserRole
from src.logger import get_logger

logger = get_logger("api_server")

# -----------------------------
# 🔧 API Models
# -----------------------------

class FirewallRequest(BaseModel):
    """Request model for firewall evaluation"""
    prompt: str = Field(..., description="User prompt to evaluate", min_length=1, max_length=10000)
    user_role: str = Field(..., description="User role: student, developer, or admin")
    org_id: str = Field(..., description="Organization ID for multi-tenant isolation", min_length=1)
    session_id: Optional[str] = Field(None, description="Optional session identifier")

class FirewallResponse(BaseModel):
    """Response model for firewall evaluation"""
    # Core decision
    decision: str = Field(..., description="Policy decision: ALLOW, REWRITE, or BLOCK")
    explanation: str = Field(..., description="Human-readable explanation")
    
    # Analysis results
    risk_level: str = Field(..., description="Risk assessment: LOW, MEDIUM, or HIGH")
    risk_score: float = Field(..., description="Numerical risk score (0.0-1.0)")
    intent: str = Field(..., description="Classified intent")
    intent_confidence: str = Field(..., description="Classification confidence")
    
    # Execution metadata
    session_id: str = Field(..., description="Session identifier")
    processing_time_ms: int = Field(..., description="Pipeline execution time")
    llm_invoked: bool = Field(..., description="Whether LLM was called")
    policy_version: str = Field(..., description="Policy version used for decision")
    
    # Sanitization info (if applicable)
    sanitized: bool = Field(..., description="Whether prompt was sanitized")
    transformations: List[str] = Field(default_factory=list, description="Applied transformations")
    
    # Governance transparency (REWRITE decisions only)
    original_prompt: Optional[str] = Field(None, description="Original user prompt (for governance transparency)")
    rewritten_prompt: Optional[str] = Field(None, description="Rewritten prompt after sanitization (REWRITE decisions only)")

class AuditLogResponse(BaseModel):
    """Response model for audit log entries"""
    event_id: str
    timestamp: str
    session_id: str
    user_role: str
    prompt_length: int
    risk_level: str
    intent: str
    decision: str
    explanation: str
    pipeline_latency_ms: int
    llm_invoked: bool
    policy_version: str
    # Governance transparency
    original_prompt: Optional[str] = None
    rewritten_prompt: Optional[str] = None

class AuditStatsResponse(BaseModel):
    """Response model for audit statistics"""
    total_requests: int
    decisions: Dict[str, int]
    intents: Dict[str, int]
    roles: Dict[str, int]
    avg_latency_ms: float

# -----------------------------
# 🚀 FastAPI Application
# -----------------------------

app = FastAPI(
    title="AI Prompt Firewall API",
    description="Production API for AI prompt security and governance",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add CORS middleware for web UI access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize components
# Initialize components
firewall_controller = FirewallController()
audit_logger = get_audit_logger()

# Startup check for LLM availability
logger.info("Performing startup diagnostics...")
if firewall_controller.llm_client.is_available():
    logger.info("✅ LLM Client is configured and available")
else:
    logger.warning("⚠️ LLM Client is unavailable. Check your GROQ_API_KEY in .env")

# -----------------------------
# 🛡️ Firewall Endpoints
# -----------------------------

@app.post("/firewall/evaluate", response_model=FirewallResponse)
async def evaluate_prompt(request: FirewallRequest):
    """
    Evaluate a prompt through the AI Prompt Firewall.
    
    This is the main enforcement endpoint that processes prompts
    through the complete security pipeline.
    """
    try:
        # Validate required org_id
        if not request.org_id or not request.org_id.strip():
            raise HTTPException(status_code=400, detail="org_id is required for multi-tenant isolation")
        
        # Validate user role
        try:
            user_role = UserRole(request.user_role.lower())
        except ValueError:
            raise HTTPException(
                status_code=400, 
                detail=f"Invalid user_role. Must be one of: {[r.value for r in UserRole]}"
            )
        
        # Process through firewall
        logger.info(f"Processing firewall request for org: {request.org_id}, role: {user_role.value}")
        result = firewall_controller.process_prompt(
            prompt=request.prompt,
            user_role=user_role,
            org_id=request.org_id,
            session_id=request.session_id
        )
        
        # Convert to API response format
        # Governance transparency: expose original and rewritten prompts for REWRITE decisions
        original_prompt = None
        rewritten_prompt = None
        if result.policy_decision.action.value == "REWRITE":
            original_prompt = result.original_prompt
            rewritten_prompt = result.rewritten_prompt
        
        response = FirewallResponse(
            decision=result.policy_decision.action.value,
            explanation=result.policy_decision.explanation,
            risk_level=result.risk_analysis.risk_level.value,
            risk_score=result.risk_analysis.risk_score,
            intent=result.intent_classification.intent.value,
            intent_confidence=result.intent_classification.confidence.value,
            session_id=result.audit_entry.session_id,
            processing_time_ms=result.processing_time_ms,
            llm_invoked=result.sanitization is not None or result.policy_decision.action.value in ["ALLOW", "REWRITE"],
            policy_version=result.audit_entry.policy_version,
            sanitized=result.sanitization is not None,
            transformations=result.sanitization.applied_transforms if result.sanitization else [],
            original_prompt=original_prompt,
            rewritten_prompt=rewritten_prompt
        )
        
        logger.info(f"Firewall evaluation complete: {result.policy_decision.action.value}")
        return response
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Firewall evaluation failed: {e}")
        raise HTTPException(status_code=500, detail="Internal firewall error")

# -----------------------------
# 📊 Audit Endpoints
# -----------------------------

@app.get("/audit/logs", response_model=List[AuditLogResponse])
async def get_audit_logs(
    org_id: str = Query(..., description="Organization ID for multi-tenant isolation"),
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of entries"),
    session_id: Optional[str] = Query(None, description="Filter by session ID"),
    user_role: Optional[str] = Query(None, description="Filter by user role"),
    decision: Optional[str] = Query(None, description="Filter by decision type")
):
    """
    Retrieve audit log entries with optional filtering, scoped by organization.
    
    Provides read-only access to firewall execution history
    for governance and compliance purposes.
    """
    try:
        # Validate required org_id
        if not org_id or not org_id.strip():
            raise HTTPException(status_code=400, detail="org_id is required for multi-tenant isolation")
        
        logger.info(f"Retrieving audit logs for org: {org_id}, limit={limit}, filters=session_id:{session_id}, role:{user_role}, decision:{decision}")
        
        entries = audit_logger.get_audit_entries(
            org_id=org_id,
            limit=limit,
            session_id=session_id,
            user_role=user_role,
            decision=decision
        )
        
        # Convert to API response format
        response = []
        for entry in entries:
            response.append(AuditLogResponse(
                event_id=entry.event_id,
                timestamp=entry.timestamp,
                session_id=entry.session_id,
                user_role=entry.user_role,
                prompt_length=entry.prompt_length,
                risk_level=entry.risk["level"],
                intent=entry.intent["label"],
                decision=entry.policy["decision"],
                explanation=entry.policy["explanation"],
                pipeline_latency_ms=entry.pipeline_latency_ms,
                llm_invoked=entry.llm["invoked"],
                policy_version=getattr(entry, 'policy_version', '1.0.0'),
                original_prompt=getattr(entry, 'original_prompt', None),
                rewritten_prompt=getattr(entry, 'rewritten_prompt', None)
            ))
        
        logger.info(f"Retrieved {len(response)} audit entries for org: {org_id}")
        return response
        
    except Exception as e:
        logger.error(f"Failed to retrieve audit logs: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve audit logs")

@app.get("/audit/logs/{session_id}", response_model=List[AuditLogResponse])
async def get_session_audit_logs(
    session_id: str,
    org_id: str = Query(..., description="Organization ID for multi-tenant isolation")
):
    """
    Retrieve all audit log entries for a specific session, scoped by organization.
    
    Useful for tracing the complete history of a user session.
    """
    try:
        # Validate required org_id
        if not org_id or not org_id.strip():
            raise HTTPException(status_code=400, detail="org_id is required for multi-tenant isolation")
        
        logger.info(f"Retrieving audit logs for org: {org_id}, session: {session_id}")
        
        entries = audit_logger.get_audit_entries(
            org_id=org_id,
            limit=1000,  # High limit for session-specific queries
            session_id=session_id
        )
        
        # Convert to API response format
        response = []
        for entry in entries:
            response.append(AuditLogResponse(
                event_id=entry.event_id,
                timestamp=entry.timestamp,
                session_id=entry.session_id,
                user_role=entry.user_role,
                prompt_length=entry.prompt_length,
                risk_level=entry.risk["level"],
                intent=entry.intent["label"],
                decision=entry.policy["decision"],
                explanation=entry.policy["explanation"],
                pipeline_latency_ms=entry.pipeline_latency_ms,
                llm_invoked=entry.llm["invoked"],
                policy_version=getattr(entry, 'policy_version', '1.0.0'),
                original_prompt=getattr(entry, 'original_prompt', None),
                rewritten_prompt=getattr(entry, 'rewritten_prompt', None)
            ))
        
        logger.info(f"Retrieved {len(response)} audit entries for org: {org_id}, session: {session_id}")
        return response
        
    except Exception as e:
        logger.error(f"Failed to retrieve session audit logs: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve session audit logs")

@app.get("/audit/stats", response_model=AuditStatsResponse)
async def get_audit_stats(org_id: str = Query(..., description="Organization ID for multi-tenant isolation")):
    """
    Get governance statistics from audit data, scoped by organization.
    
    Provides high-level metrics for governance dashboard
    and compliance reporting.
    """
    try:
        # Validate required org_id
        if not org_id or not org_id.strip():
            raise HTTPException(status_code=400, detail="org_id is required for multi-tenant isolation")
        
        logger.info(f"Generating audit statistics for org: {org_id}")
        
        stats = audit_logger.get_audit_stats(org_id=org_id)
        
        response = AuditStatsResponse(
            total_requests=stats.get("total_requests", 0),
            decisions=stats.get("decisions", {}),
            intents=stats.get("intents", {}),
            roles=stats.get("roles", {}),
            avg_latency_ms=stats.get("avg_latency_ms", 0.0)
        )
        
        logger.info(f"Audit statistics generated successfully for org: {org_id}")
        return response
        
    except Exception as e:
        logger.error(f"Failed to generate audit statistics for org {org_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate audit statistics")

# -----------------------------
# 🔍 Health Check Endpoints
# -----------------------------

@app.get("/health")
async def health_check():
    """Health check endpoint for monitoring"""
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "service": "ai-prompt-firewall-api",
        "version": "1.0.0"
    }

@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "service": "AI Prompt Firewall API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health",
        "endpoints": {
            "firewall": "/firewall/evaluate",
            "audit_logs": "/audit/logs",
            "audit_stats": "/audit/stats"
        }
    }

# -----------------------------
# 🚀 Server Startup
# -----------------------------

if __name__ == "__main__":
    print("Starting AI Prompt Firewall API Server")
    print("=" * 50)
    print("🛡️  Firewall: /firewall/evaluate")
    print("📊 Audit Logs: /audit/logs")
    print("📈 Statistics: /audit/stats")
    print("📚 Documentation: /docs")
    print("=" * 50)
    
    uvicorn.run(
        "api_server:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
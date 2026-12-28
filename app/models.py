from typing import Optional, Literal, Dict, Any, List
from pydantic import BaseModel, Field, model_serializer, model_validator
import uuid

from .indepora import EvidenceAssuranceBinding


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


def _contains_nul(value: Any) -> bool:
    """Return True if a value contains a NUL byte anywhere."""
    if isinstance(value, str):
        return "\x00" in value

    if isinstance(value, dict):
        return any(
            _contains_nul(key) or _contains_nul(val)
            for key, val in value.items()
        )

    if isinstance(value, (list, tuple)):
        return any(_contains_nul(item) for item in value)

    return False


class ActionRequest(BaseModel):
    """A proposed agent action submitted for evaluation."""

    protocol_version: str = Field(
        "1.0",
        max_length=16,
        description="Canonical Cyraduct action-envelope version",
    )

    request_id: Optional[str] = Field(
        None,
        max_length=128,
        description="Caller-supplied idempotency/correlation identifier",
    )

    agent_id: str = Field(
        ...,
        max_length=256,
        description="Identity of the acting agent",
    )

    principal: Optional[str] = Field(
        None,
        max_length=512,
        description="Owning org/team, e.g. 'org:acme:finance'",
    )

    framework: Optional[str] = Field(
        None,
        max_length=256,
        description="Agent framework in use, e.g. 'langchain', 'custom'",
    )

    action_type: str = Field(
        ...,
        max_length=256,
        description="e.g. 'wire_transfer', 'delete_vm', 'read_ehr'",
    )

    consequence_class: str = Field(
        ...,
        max_length=128,
        description=(
            "e.g. financial_transfer, infra_change, "
            "health_record_access, generic_tool_call, low_risk"
        ),
    )

    purpose: Optional[str] = Field(
        None,
        max_length=2048,
        description="Stated purpose/justification for the action",
    )

    consumer: Optional[str] = Field(
        None,
        max_length=512,
        description="Who/what receives the effect of this action",
    )

    jurisdiction: Optional[str] = Field(
        None,
        max_length=128,
        description="Applicable jurisdiction, e.g. 'US', 'EU'",
    )

    payload: Dict[str, Any] = Field(
        default_factory=dict,
        description="Action-specific parameters",
    )

    policy_pack: str = Field(
        "generic",
        max_length=256,
        description="Which policy pack to evaluate against",
    )

    evidence_refs: List[str] = Field(
        default_factory=list,
        description="IDs of registered evidence packages this action relies on",
    )

    indepora_record: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "Signed INDEPORA Continuity Record. Cyraduct verifies it and derives "
            "evidence_assurance; callers must not supply assurance facts directly."
        ),
    )

    evidence_assurance: Optional[EvidenceAssuranceBinding] = Field(
        None,
        description="Trusted facts derived from a verified INDEPORA Continuity Record",
    )

    @model_validator(mode="after")
    def reject_unsafe_strings(self):
        """Reject NUL bytes anywhere in request-controlled data."""
        values_to_check = (
            self.protocol_version,
            self.request_id,
            self.agent_id,
            self.principal,
            self.framework,
            self.action_type,
            self.consequence_class,
            self.purpose,
            self.consumer,
            self.jurisdiction,
            self.payload,
            self.policy_pack,
            self.evidence_refs,
            self.indepora_record,
            self.evidence_assurance.model_dump() if self.evidence_assurance else None,
        )

        if any(_contains_nul(value) for value in values_to_check):
            raise ValueError("NUL byte is not permitted in action request")

        return self


class PolicyDecision(BaseModel):
    decision: Literal["allow", "deny", "conditional"]
    reasons: list[str]
    policy_pack: str
    policy_pack_version: str
    matched_rules: list[str]


class AgentInfo(BaseModel):
    agent_id: str
    principal: Optional[str] = None
    framework: Optional[str] = None


class ActionInfo(BaseModel):
    type: str
    consequence_class: str
    consequence_score: float
    score_factors: List[str]
    parameters_hash: str


class PolicyInfo(BaseModel):
    policy_pack: str
    policy_pack_version: str
    matched_rules: List[str]
    reasons: List[str]


class EvidenceInfo(BaseModel):
    evidence_refs: List[str] = Field(default_factory=list)


class SignatureInfo(BaseModel):
    alg: Literal["Ed25519"] = "Ed25519"
    key_id: str
    value: str


class ApprovalInfo(BaseModel):
    """The named person who approved the action. Covered by the receipt's signature."""
    approver_id: str
    approver_name: str
    approved_at: str
    requested_receipt_id: str  # the conditional receipt that asked for a person
    reason: Optional[str] = None


class Receipt(BaseModel):
    """
    Independently verifiable action receipt.

    Verification does not require trusting Cyraduct's server: fetch the
    public key from /v1/public-key and verify `signature.value` over the
    canonical JSON representation of all immutable receipt claims, including
    the decision and policy metadata. Mutable lifecycle fields (`revoked`,
    `consumed_at`) are checked separately by the enforcement service.
    """
    receipt_id: str
    action_id: str
    decision: Literal["allow", "conditional"]  # denies never get a receipt
    agent: AgentInfo
    action: ActionInfo
    policy: PolicyInfo
    evidence: EvidenceInfo
    evidence_assurance: Optional[EvidenceAssuranceBinding] = None
    issued_at: str
    expires_at: str
    action_hash: str
    prev_receipt_hash: Optional[str] = None
    signature: SignatureInfo
    revoked: bool = False
    consumed_at: Optional[str] = None  # set on first successful broker execution; see app/routers/broker.py
    authorization_type: Literal["policy", "runtime"] = "policy"
    runtime_decision: Optional[Literal["allow"]] = None
    approval: Optional[ApprovalInfo] = None

    @model_serializer(mode="wrap")
    def _leave_out_empty_approval(self, handler):
        # The signature covers every field. Receipts signed before approvals
        # existed do not have this one, so it must not appear on them as null.
        data = handler(self)
        if data.get("approval") is None:
            data.pop("approval", None)
        return data


class VerifyResult(BaseModel):
    valid: bool
    reason: str
    receipt: Optional[Receipt] = None


class EvidencePackage(BaseModel):
    evidence_id: str
    label: str = Field(
        ...,
        description="e.g. 'soc2_type2', 'model_card_v3', 'human_approval'",
    )
    content_hash: str = Field(
        ...,
        description="SHA-256 hash of the underlying evidence document",
    )
    registered_at: str
    registered_by: Optional[str] = None


class EvidenceRegisterRequest(BaseModel):
    label: str
    content_hash: str
    registered_by: Optional[str] = None


class PartnerSubmission(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    company: str = Field(..., min_length=1, max_length=200)
    email: str = Field(..., min_length=3, max_length=320)
    role: Optional[str] = Field(None, max_length=160)
    partner_type: str = Field(..., min_length=1, max_length=80)
    message: str = Field(..., min_length=20, max_length=5000)
    utm_source: Optional[str] = Field(None, max_length=80)
    utm_medium: Optional[str] = Field(None, max_length=80)
    utm_campaign: Optional[str] = Field(None, max_length=120)
    utm_content: Optional[str] = Field(None, max_length=120)
    landing_path: Optional[str] = Field(None, max_length=200)

    @model_validator(mode="after")
    def validate_contact_fields(self):
        import re

        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", self.email):
            raise ValueError("A valid work email is required")
        if _contains_nul(self.model_dump()):
            raise ValueError("NUL byte is not permitted")
        return self


AnalyticsEventName = Literal[
    "audience_route_click",
    "finance_cta_click",
    "technical_asset_click",
    "verification_lab_start",
    "partner_form_start",
    "partner_form_submit",
    "partner_form_error",
    "outbound_click",
]


class AnalyticsEvent(BaseModel):
    event: AnalyticsEventName
    properties: Dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_event_properties(self):
        allowed_keys = {
            "audience", "destination", "cta", "asset", "action", "partner_type",
            "form_version", "utm_source", "utm_medium", "utm_campaign", "utm_content",
            "landing_path", "error_category", "source_section",
        }
        if len(self.properties) > 12 or any(key not in allowed_keys for key in self.properties):
            raise ValueError("Unsupported analytics property")
        if any(len(key) > 40 or len(value) > 160 for key, value in self.properties.items()):
            raise ValueError("Analytics property is too long")
        if _contains_nul(self.properties):
            raise ValueError("NUL byte is not permitted")
        return self

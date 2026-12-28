from __future__ import annotations
from enum import Enum
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field, computed_field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


SEVERITY_ORDER = {s: i for i, s in enumerate(
    [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
)}


class VulnerabilityType(str, Enum):
    SQL_INJECTION            = "SQL_INJECTION"
    PATH_TRAVERSAL           = "PATH_TRAVERSAL"
    COMMAND_INJECTION        = "COMMAND_INJECTION"
    CODE_INJECTION           = "CODE_INJECTION"
    SSRF                     = "SSRF"
    HARDCODED_SECRET         = "HARDCODED_SECRET"
    INSECURE_DESERIALIZATION = "INSECURE_DESERIALIZATION"
    XXE                      = "XXE"
    OPEN_REDIRECT            = "OPEN_REDIRECT"
    # Only a model can report these two. There is no pattern and no sandbox check for them.
    XSS                      = "XSS"
    WEAK_CRYPTO              = "WEAK_CRYPTO"


# Numbers of the public list of weakness types, https://cwe.mitre.org
CWE = {
    VulnerabilityType.SQL_INJECTION: 89,
    VulnerabilityType.PATH_TRAVERSAL: 22,
    VulnerabilityType.COMMAND_INJECTION: 78,
    VulnerabilityType.CODE_INJECTION: 95,
    VulnerabilityType.SSRF: 918,
    VulnerabilityType.HARDCODED_SECRET: 798,
    VulnerabilityType.INSECURE_DESERIALIZATION: 502,
    VulnerabilityType.XXE: 611,
    VulnerabilityType.OPEN_REDIRECT: 601,
    VulnerabilityType.XSS: 79,
    VulnerabilityType.WEAK_CRYPTO: 327,
}


class ProofStatus(str, Enum):
    CONFIRMED     = "CONFIRMED"      # the sandbox saw the effect of the attack
    NOT_CONFIRMED = "NOT_CONFIRMED"  # the attack ran, no effect was seen. This does not mean "safe".
    NOT_CHECKABLE = "NOT_CHECKABLE"  # this class or this file cannot be tried in the sandbox
    SKIPPED       = "SKIPPED"        # no Docker, no image, or switched off


class ExploitProof(BaseModel):
    """What the sandbox saw when it attacked one function with the inputs of one class."""
    status:     ProofStatus
    evidence:   str = ""   # the observed effect, only for CONFIRMED
    input_used: str = ""   # the input that had this effect
    detail:     str = ""   # why there is no evidence

    @property
    def confirmed(self) -> bool:
        return self.status == ProofStatus.CONFIRMED


class Certainty(str, Enum):
    CONFIRMED = "CONFIRMED"  # the sandbox saw the effect
    LIKELY    = "LIKELY"     # two independent sources agree
    POSSIBLE  = "POSSIBLE"   # one source only


class Finding(BaseModel):
    # extra='ignore' means unknown fields from LLM output are silently dropped
    # instead of raising a ValidationError - critical for robustness
    model_config = ConfigDict(extra="ignore")

    vuln_type:        VulnerabilityType
    severity:         Severity
    line_start:       int
    line_end:         int
    description:      str = Field(description="What is wrong and exactly why dangerous")
    triggering_input: str = Field(default="", description="Exact user input that triggers this vuln")
    fix:              str = Field(default="", description="One-line code fix")
    confidence:       Optional[float] = Field(default=None, ge=0.0, le=1.0)

    # Filled in by this program, never by a model.
    function:         str = ""
    code:             str = ""            # the line of the finding, without comments and passwords
    found_by:         list[str] = []      # "pattern", "openai", "groq", "sandbox"
    adjudicated:      Optional[bool] = None   # answer of the third call, if there was one
    proof:            Optional[ExploitProof] = None

    @computed_field
    @property
    def certainty(self) -> Certainty:
        if self.proof and self.proof.confirmed:
            return Certainty.CONFIRMED
        if len(self.found_by) > 1 or self.adjudicated:
            return Certainty.LIKELY
        return Certainty.POSSIBLE


class ReviewResult(BaseModel):
    findings:      list[Finding] = []
    summary:       str = ""
    has_error:     bool = False
    error_message: Optional[str] = None


class AdjudicationResult(BaseModel):
    is_real:   bool
    reasoning: str
    errored:   bool = False


class OrchestratorResult(BaseModel):
    """Answer of the two models for one function. Line numbers count from the top of the snippet."""
    agreed_findings:      list[Finding] = []   # both models found it
    adjudicated_findings: list[Finding] = []   # one model found it, the third call says it is real
    sole_findings:        list[Finding] = []   # one model found it, the third call says it is not
    openai_raw:           ReviewResult = ReviewResult()
    groq_raw:             ReviewResult = ReviewResult()
    adjudication_errors:  int = 0

    @property
    def findings(self) -> list[Finding]:
        return self.agreed_findings + self.adjudicated_findings + self.sole_findings

    @property
    def has_error(self) -> bool:
        return self.openai_raw.has_error or self.groq_raw.has_error or self.adjudication_errors > 0


class Triage(BaseModel):
    """What the static part says about one function."""
    routing:     str                                # "FULL" | "MEDIUM" | "SKIP", see detector/scorer.py
    findings:    list[Finding] = []                 # hits of the static patterns
    candidates:  dict[VulnerabilityType, int] = {}  # classes worth an attack in the sandbox, with a line
    surfaces:    list[str] = []
    style_score: float = 0.0


class Z3PropertyJSON(BaseModel):
    """
    Specification of one property. A person or a model writes this JSON, the compiler in
    formal/compiler.py turns it into Z3 terms. Never ask the LLM to write Z3 code directly.
    """
    model_config = ConfigDict(extra="ignore")
    property_name: str
    function:      str = ""             # the function that the claim is about: "clamp" or "Class.name"
    variables:     list[dict] = []      # [{"name": "x", "type": "int", "min": 0, "max": 100}]
    constraints:   list[str] = []       # assumptions about the parameters: ["low <= high"]
    assertion:     str                  # claim about the parameters and `result`: "result <= high"


class Z3Result(BaseModel):
    function:       str = ""
    property_name:  str
    status:         str   # "PROVED"|"COUNTEREXAMPLE"|"VACUOUS"|"UNSUPPORTED"|"TIMEOUT"|"ERROR"
    counterexample: Optional[dict] = None
    human_readable: str


class VulnNode(BaseModel):
    id:          str
    vuln_type:   VulnerabilityType
    severity:    Severity
    location:    str
    description: str


class ChainLink(BaseModel):
    from_id:     str
    to_id:       str
    edge_type:   str   # "ENABLES"|"AMPLIFIES"|"PREREQUISITE"
    explanation: str


class ChainResult(BaseModel):
    chain:             list[VulnNode]
    links:             list[ChainLink]
    narrative:         str
    combined_severity: Severity


class FunctionReport(BaseModel):
    name:      str
    line:      int
    routing:   str
    findings:  list[Finding] = []
    z3:        list[Z3Result] = []
    errors:    list[str] = []     # a model did not answer, for example
    not_tried: str = ""           # why the sandbox could not try the function


class FileReport(BaseModel):
    filepath:      str
    mode:          str                 # "offline" | "full"
    error:         str = ""            # set when the file could not be reviewed completely
    functions:     list[FunctionReport] = []
    attack_chains: list[ChainResult] = []
    notes:         list[str] = []
    elapsed:       float = 0.0

    @property
    def findings(self) -> list[Finding]:
        return [f for function in self.functions for f in function.findings]

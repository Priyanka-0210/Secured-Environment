"""Rule-based Permission Engine for Secured_Environment.

Implements fail-closed, deny-overrides-allow policy evaluation:
1. Unknown, inactive, or malformed inputs are immediately denied.
2. Explicit DENY rules and agent blocked_paths take precedence over everything.
3. Unlisted action types for an agent are denied.
4. Package installs and network access are evaluated against explicit allowlists.
5. REQUIRE_APPROVAL takes precedence over ALLOW; unmatched requests fail closed.
"""

from __future__ import annotations

import re

from security.permission_engine.models import (
    ActionRequest,
    ActionType,
    AgentProfile,
    Decision,
    PolicyDecision,
    PolicyRule,
    RiskLevel,
)
from security.permission_engine.path_utils import (
    UnsafeTargetError,
    is_within_workspace,
    matches_target_pattern,
    normalize_command_target,
    normalize_network_target,
    normalize_package_target,
    normalize_path_target,
)
from security.policies.default_policy import build_default_agents, build_default_rules

_FILE_ACTIONS = {
    ActionType.FILE_READ,
    ActionType.FILE_WRITE,
    ActionType.FILE_DELETE,
    ActionType.CONFIG_MODIFY,
    ActionType.CREDENTIAL_ACCESS,
}
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:/")
_DRIVE_GLOB_PREFIX = "[A-Za-z]:/"

class PermissionEngine:
    """Evaluates agent action requests against security policies (fail-closed)."""

    def __init__(
        self,
        rules: list[PolicyRule] | None = None,
        agents: dict[str, AgentProfile] | None = None,
        *,
        fail_closed: bool = True,
    ) -> None:
        self._fail_closed = fail_closed
        self._rules = sorted(
            rules if rules is not None else build_default_rules(),
            key=lambda rule: rule.priority,
        )
        self._agents: dict[str, AgentProfile] = (
            dict(agents) if agents is not None else build_default_agents()
        )

    @property
    def fail_closed(self) -> bool:
        """Return whether the engine enforces fail-closed fallback behavior."""
        return self._fail_closed

    def list_rules(self) -> list[PolicyRule]:
        """Return active policy rules ordered by priority."""
        return list(self._rules)

    def list_agents(self) -> list[AgentProfile]:
        """Return all registered agent profiles."""
        return list(self._agents.values())

    def get_agent(self, agent_id: str) -> AgentProfile | None:
        """Return an agent profile by ID, or None if not registered."""
        return self._agents.get(agent_id)

    def register_agent(self, profile: AgentProfile) -> AgentProfile:
        """Register or update an agent profile."""
        self._agents[profile.agent_id] = profile
        return profile

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        """Evaluate an ActionRequest and return an immutable PolicyDecision."""
        try:
            return self._evaluate_internal(request)
        except UnsafeTargetError as exc:
            return self._build_decision(
                request=request,
                normalized_target="<unsafe-target>",
                decision=Decision.DENY,
                risk_level=RiskLevel.CRITICAL,
                rule_id="FAIL_CLOSED_UNSAFE_TARGET",
                reason=f"Target rejected by input validation: {exc}",
            )
        except Exception:
            return self._build_decision(
                request=request,
                normalized_target="<error>",
                decision=Decision.DENY,
                risk_level=RiskLevel.CRITICAL,
                rule_id="FAIL_CLOSED_INTERNAL_ERROR",
                reason="Permission engine encountered an error and failed closed.",
            )

    def _evaluate_internal(self, request: ActionRequest) -> PolicyDecision:
        agent = self._agents.get(request.agent_id)
        if agent is None:
            return self._build_decision(
                request=request,
                normalized_target=request.target,
                decision=Decision.DENY,
                risk_level=RiskLevel.HIGH,
                rule_id="FAIL_CLOSED_UNKNOWN_AGENT",
                reason=f"Agent '{request.agent_id}' is not registered.",
            )

        if not agent.active:
            return self._build_decision(
                request=request,
                normalized_target=request.target,
                decision=Decision.DENY,
                risk_level=RiskLevel.HIGH,
                rule_id="DENY_INACTIVE_AGENT",
                reason=f"Agent '{request.agent_id}' is suspended or inactive.",
            )

        normalized_target = self._normalize_target(request, agent.workspace_root)

        if request.action in _FILE_ACTIONS:
            for blocked in agent.blocked_paths:
                if self._match_rule_pattern(normalized_target, blocked, agent.workspace_root, request.action):
                    return self._build_decision(
                        request=request,
                        normalized_target=normalized_target,
                        decision=Decision.DENY,
                        risk_level=RiskLevel.HIGH,
                        rule_id="DENY_AGENT_BLOCKED_PATH",
                        reason=f"Target '{normalized_target}' is explicitly blocked for agent '{agent.agent_id}'.",
                    )

        deny_rule = self._find_matching_rule(
            Decision.DENY, request.action, normalized_target, agent.workspace_root
        )
        if deny_rule is not None:
            return self._build_decision(
                request=request,
                normalized_target=normalized_target,
                decision=Decision.DENY,
                risk_level=deny_rule.risk_level,
                rule_id=deny_rule.rule_id,
                reason=deny_rule.reason,
            )

        if request.action in _FILE_ACTIONS and not is_within_workspace(
            normalized_target, agent.workspace_root
        ):
            return self._build_decision(
                request=request,
                normalized_target=normalized_target,
                decision=Decision.DENY,
                risk_level=RiskLevel.HIGH,
                rule_id="DENY_OUTSIDE_WORKSPACE",
                reason=f"Target '{normalized_target}' is outside workspace '{agent.workspace_root}'.",
            )

        if request.action not in agent.allowed_actions:
            return self._build_decision(
                request=request,
                normalized_target=normalized_target,
                decision=Decision.DENY,
                risk_level=RiskLevel.HIGH,
                rule_id="DENY_ACTION_NOT_GRANTED",
                reason=f"Action '{request.action.value}' is not enabled for agent '{agent.agent_id}'.",
            )

        if request.action == ActionType.PACKAGE_INSTALL:
            return self._evaluate_package_install(request, normalized_target, agent)

        if request.action == ActionType.NETWORK_ACCESS:
            return self._evaluate_network_access(request, normalized_target, agent)

        allow_rule = self._find_matching_rule(
            Decision.ALLOW, request.action, normalized_target, agent.workspace_root
        )
        approval_rule = self._find_matching_rule(
            Decision.REQUIRE_APPROVAL, request.action, normalized_target, agent.workspace_root
        )

        if approval_rule is not None and (
            allow_rule is None or approval_rule.priority < allow_rule.priority
        ):
            return self._build_decision(
                request=request,
                normalized_target=normalized_target,
                decision=Decision.REQUIRE_APPROVAL,
                risk_level=approval_rule.risk_level,
                rule_id=approval_rule.rule_id,
                reason=approval_rule.reason,
            )

        if allow_rule is not None:
            return self._build_decision(
                request=request,
                normalized_target=normalized_target,
                decision=Decision.ALLOW,
                risk_level=allow_rule.risk_level,
                rule_id=allow_rule.rule_id,
                reason=allow_rule.reason,
            )

        return self._build_decision(
            request=request,
            normalized_target=normalized_target,
            decision=Decision.DENY,
            risk_level=RiskLevel.MEDIUM,
            rule_id="FAIL_CLOSED_DEFAULT_DENY",
            reason="No matching allow rule; failing closed.",
        )

    def _evaluate_package_install(
        self, request: ActionRequest, normalized_pkg: str, agent: AgentProfile
    ) -> PolicyDecision:
        approved = {normalize_package_target(pkg) for pkg in agent.approved_packages}
        if normalized_pkg in approved:
            return self._build_decision(
                request=request,
                normalized_target=normalized_pkg,
                decision=Decision.REQUIRE_APPROVAL,
                risk_level=RiskLevel.MEDIUM,
                rule_id="APPROVAL_APPROVED_PACKAGE_INSTALL",
                reason=f"Package '{normalized_pkg}' is on the approved list and requires human authorization.",
            )
        return self._build_decision(
            request=request,
            normalized_target=normalized_pkg,
            decision=Decision.DENY,
            risk_level=RiskLevel.HIGH,
            rule_id="DENY_UNAPPROVED_PACKAGE",
            reason=f"Package '{normalized_pkg}' is not in the agent's approved package list.",
        )

    def _evaluate_network_access(
        self, request: ActionRequest, normalized_host: str, agent: AgentProfile
    ) -> PolicyDecision:
        allowed_domains = [d.lower().lstrip(".") for d in agent.allowed_domains]
        if any(
            normalized_host == domain or normalized_host.endswith("." + domain)
            for domain in allowed_domains
        ):
            return self._build_decision(
                request=request,
                normalized_target=normalized_host,
                decision=Decision.ALLOW,
                risk_level=RiskLevel.LOW,
                rule_id="ALLOW_APPROVED_DOMAIN",
                reason=f"Destination '{normalized_host}' is in the agent's allowed domain list.",
            )
        return self._build_decision(
            request=request,
            normalized_target=normalized_host,
            decision=Decision.DENY,
            risk_level=RiskLevel.HIGH,
            rule_id="DENY_UNAUTHORIZED_NETWORK",
            reason=f"Destination '{normalized_host}' is not an authorized network target.",
        )

    def _normalize_target(self, request: ActionRequest, workspace_root: str) -> str:
        if request.action in _FILE_ACTIONS:
            return normalize_path_target(request.target, workspace_root)
        if request.action == ActionType.PACKAGE_INSTALL:
            return normalize_package_target(request.target)
        if request.action == ActionType.NETWORK_ACCESS:
            return normalize_network_target(request.target)
        if request.action == ActionType.COMMAND_EXECUTE:
            return normalize_command_target(request.target)
        return request.target.strip()

    def _find_matching_rule(
        self,
        effect: Decision,
        action: ActionType,
        normalized_target: str,
        workspace_root: str,
    ) -> PolicyRule | None:
        for rule in self._rules:
            if rule.effect != effect or action not in rule.actions:
                continue
            for pattern in rule.target_patterns:
                if self._match_rule_pattern(normalized_target, pattern, workspace_root, action):
                    return rule
        return None

    def _match_rule_pattern(
        self,
        normalized_target: str,
        pattern: str,
        workspace_root: str,
        action: ActionType,
    ) -> bool:
        if pattern == _DRIVE_GLOB_PREFIX:
            return bool(_WINDOWS_PATH_RE.match(normalized_target))
        if pattern == f"{_DRIVE_GLOB_PREFIX}*":
            return bool(_WINDOWS_PATH_RE.match(normalized_target))
        if pattern == "[A-Za-z]:/**":
            return bool(_WINDOWS_PATH_RE.match(normalized_target))
        case_insensitive = action == ActionType.NETWORK_ACCESS or bool(
            _WINDOWS_PATH_RE.match(normalized_target)
        )
        return matches_target_pattern(
            normalized_target,
            pattern,
            workspace_root,
            case_insensitive=case_insensitive,
        )

    @staticmethod
    def _build_decision(
        *,
        request: ActionRequest,
        normalized_target: str,
        decision: Decision,
        risk_level: RiskLevel,
        rule_id: str,
        reason: str,
    ) -> PolicyDecision:
        return PolicyDecision(
            agent_id=request.agent_id,
            action=request.action,
            target=request.target,
            normalized_target=normalized_target,
            decision=decision,
            allowed=decision == Decision.ALLOW,
            requires_approval=decision == Decision.REQUIRE_APPROVAL,
            risk_level=risk_level,
            matched_rule_id=rule_id,
            reason=reason,
        )

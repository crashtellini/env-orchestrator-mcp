"""Cross-platform preflight and bounded generated variable declarations."""
from dataclasses import replace
from .policy import PolicyError, NAME, valid_env


def effective_variables(project, vault):
    names = vault.generated_names(project.slug)
    rule = project.generated_rule
    if not names:
        return project
    if not rule or len(names) > rule.limit:
        raise PolicyError("Generated declaration policy mismatch")
    if any(not rule.matches(n) or any(v.name == n for v in project.variables) for n in names):
        raise PolicyError("Generated declaration scope mismatch")
    return replace(project, variables=project.variables + tuple(rule.variable(n) for n in names))


def select_variables(project, vault, environment, names=None, *, declare=False):
    """Validate whole request before declaring any new names; never accept values."""
    if declare:
        project.assert_write(environment)
    else:
        valid_env(environment)
    current = effective_variables(project, vault)
    if names is None:
        return current
    if (not isinstance(names, list) or not 1 <= len(names) <= 128
            or any(not isinstance(name, str) or not NAME.fullmatch(name) for name in names)):
        raise PolicyError("Use a bounded list of variable names")
    wanted = set(names)
    known = {v.name: v for v in current.variables}
    new = wanted - known.keys()
    rule = current.generated_rule
    if (any(environment not in known[name].environments for name in wanted & known.keys())
            or (new and (not rule or environment not in rule.environments or any(not rule.matches(name) for name in new)))):
        raise PolicyError("Variable outside owner-approved policy")
    if new:
        if not declare:
            # Read-only plan has the same bound as the actual declaration.
            if len(set(vault.generated_names(project.slug)) | new) > rule.limit:
                raise PolicyError("Generated variable budget exhausted")
            current = replace(current, variables=current.variables + tuple(rule.variable(n) for n in sorted(new)))
        else:
            vault.declare_generated(project, new)
            current = effective_variables(project, vault)
    return replace(current, variables=tuple(v for v in current.variables if v.name in wanted))


def blocked_variables(project, vault, environment, inventory):
    """Block only affected variables, but inspect all their destinations first."""
    blocked = {}
    for var in project.for_environment(environment):
        actions = []
        for dest in sorted(var.destinations):
            rows = inventory.get(dest, {}).get("items", [])
            item = next((row for row in rows if row.get("name") == var.name), None)
            actions.append(item["action"] if item else "destination_unavailable")
        if all(a == "present_unverified" for a in actions):
            continue
        if any(a in {"destination_unavailable", "blocked_scope", "blocked_previous_write_claim", "blocked_policy"} for a in actions):
            blocked[var.name] = "destination_unavailable_or_blocked"
        elif (var.source == "generated" and "present_unverified" in actions
              and not vault.exists(project.slug, environment, var.name)):
            # A write-only destination may already have a different value.
            # Do not mint a conflicting replacement for its other destinations.
            blocked[var.name] = "existing_value_without_canonical_source"
        elif any(a in {"needs_source_enrollment", "needs_local_source"} for a in actions):
            blocked[var.name] = "source_unavailable"
        elif "needs_enrollment" in actions:
            blocked[var.name] = "needs_canonical_source"
    return blocked

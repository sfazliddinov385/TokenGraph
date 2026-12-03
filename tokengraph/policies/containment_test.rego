package tokengraph.containment_test

import data.tokengraph.containment.decision
import rego.v1

base := {
	"action": "remove_app_secret",
	"evidence": "matched",
	"account_tier": "standard",
	"confidence": "confirmed",
	"app_tier": "single",
	"key_usage": "unused",
}

test_standard if {
	decision == "allow" with input as base
}

test_shared if {
	decision == "review" with input as object.union(base, {"app_tier": "shared"})
}

test_in_use if {
	decision == "block" with input as object.union(base, {"key_usage": "in_use"})
}

test_protected if {
	decision == "review" with input as object.union(base, {"account_tier": "break_glass"})
}

test_missing_evidence if {
	decision == "block" with input as object.union(base, {"evidence": "missing"})
}

test_delete_app if {
	decision == "block" with input as object.union(base, {"action": "delete_app"})
}

test_lockout if {
	decision == "block" with input as object.union(base, {"action": "lock_account"})
}

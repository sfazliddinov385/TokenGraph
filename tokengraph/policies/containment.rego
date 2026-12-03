package tokengraph.containment

import rego.v1

default decision := "block"

matching contains i if {
    some i, rule in data.tokengraph_rules
    every name, allowed in rule.when {
        object.get(input, name, null) in allowed
    }
}

decision := data.tokengraph_rules[min(matching)].decision if {
    count(matching) > 0
}

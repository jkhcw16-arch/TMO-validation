package comparative
import rego.v1
outcomes := [valid(c) | some i; c := input[i]]
valid(c) := true if { c.measure < c.threshold; c.edge == 1 }
else := true if { c.measure >= c.threshold; c.edge == 0 }
else := false

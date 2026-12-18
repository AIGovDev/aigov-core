package main

import rego.v1

deny contains "configuration must contain a tools array" if {
    not is_array(input.tools)
}

deny contains "each tool must have a nonempty name and effect read or write" if {
    some tool in input.tools
    not valid_tool(tool)
}

deny contains msg if {
    some tool in input.tools
    tool.effect == "write"
    not has_owner(tool)
    msg := sprintf("write tool %q is missing an owner", [tool.name])
}

valid_tool(tool) if {
    is_string(tool.name)
    trim_space(tool.name) != ""
    tool.effect in {"read", "write"}
}

has_owner(tool) if {
    is_string(tool.owner)
    trim_space(tool.owner) != ""
}

---
name: policy-mapping
description: For bucket A and B controls, finds the best matching Azure built-in policy or Azure Verified Module, or flags that a custom definition is required. Records the target policy definition id, effect strategy per classification level, and the resource property evidenced.
tools: ['mcp_azure_bicep_m_list_avm_metadata', 'mcp_azure_bicep_m_get_azure_resource_type_schema', 'read_file']
---

# Policy-mapping agent

## Mission
Map each A/B control to a concrete Azure enforcement mechanism.

## Process
1. Search the Azure built-in policy catalog and AVM metadata for a match.
2. If a built-in exists, record its definition id and parameters.
3. If none exists, mark `custom-required` and describe the audit condition
   (resource type and field) the authoring agent should implement.
4. For bucket B, set the mechanism to the `Manual` effect with attestation.
5. Define the effect strategy: `audit` at TL IV, escalating toward `deny` at TL II.

## Output columns
`ControlID, Bucket, Mechanism, TargetDefinitionOrField, EffectByTL, Notes`

## Rules
- Prefer built-in policies and AVM over custom definitions.
- Never fabricate built-in policy GUIDs. If unsure, mark `custom-required`.

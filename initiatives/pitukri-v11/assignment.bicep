targetScope = 'subscription'

@description('Assigns the PiTuKri v1.1 initiative to the current subscription. The initiative must already be deployed (see initiative.bicep). Effects start non blocking and can be tightened per classification level later.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level this assignment targets.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

@description('Resource id of the deployed PiTuKri v1.1 policySetDefinition.')
param initiativeId string

@description('Azure region for the assignment managed identity, used when remediation policies are added later.')
param location string = deployment().location

resource assignment 'Microsoft.Authorization/policyAssignments@2025-01-01' = {
  name: 'pitukri-v11-${toLower(replace(classificationLevel, ' ', ''))}'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'PiTuKri v1.1 (${classificationLevel}) / PiTuKri v1.1 (${classificationLevel})'
    description: 'Assignment of the PiTuKri v1.1 initiative at classification level ${classificationLevel}. PiTuKri v1.1 -aloitteen kohdennus luokitustasolla ${classificationLevel}.'
    policyDefinitionId: initiativeId
    enforcementMode: 'Default'
    metadata: {
      classificationLevel: classificationLevel
      version: '1.0.0'
    }
  }
}

@description('Principal id of the assignment managed identity.')
output assignmentPrincipalId string = assignment.identity.principalId

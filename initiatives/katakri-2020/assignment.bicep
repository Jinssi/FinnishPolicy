targetScope = 'subscription'

@description('Assigns the Katakri 2020 initiative to the current subscription. The initiative must already be deployed (see initiative.bicep). Effects start non blocking and can be tightened per classification level later.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level this assignment targets.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

@description('Resource id of the deployed Katakri 2020 policySetDefinition.')
param initiativeId string

@description('Azure region for the assignment managed identity, used when remediation policies are added later.')
param location string = deployment().location

resource assignment 'Microsoft.Authorization/policyAssignments@2025-01-01' = {
  name: 'katakri-2020-${toLower(replace(classificationLevel, ' ', ''))}'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'Katakri 2020 (${classificationLevel}) / Katakri 2020 (${classificationLevel})'
    description: 'Assignment of the Katakri 2020 initiative at classification level ${classificationLevel}. Katakri 2020 -aloitteen kohdennus luokitustasolla ${classificationLevel}.'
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

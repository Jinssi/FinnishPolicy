targetScope = 'subscription'

@description('Assigns the KriPa pilvipalvelukriteerit (luonnos) initiative to the current subscription. The initiative must already be deployed (see initiative.bicep). Effects start non blocking and can be tightened per classification level later.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level this assignment targets.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

@description('Resource id of the deployed KriPa pilvipalvelukriteerit policySetDefinition.')
param initiativeId string

@description('Azure region for the assignment managed identity, used when remediation policies are added later.')
param location string = deployment().location

resource assignment 'Microsoft.Authorization/policyAssignments@2025-01-01' = {
  name: 'kripa-draft-${toLower(replace(classificationLevel, ' ', ''))}'
  location: location
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    displayName: 'KriPa pilvipalvelukriteerit (${classificationLevel}) / KriPa cloud service criteria (${classificationLevel})'
    description: 'Assignment of the KriPa pilvipalvelukriteerit initiative at classification level ${classificationLevel}. KriPa-pilvipalvelukriteeristön kohdennus luokitustasolla ${classificationLevel}.'
    policyDefinitionId: initiativeId
    enforcementMode: 'Default'
    metadata: {
      classificationLevel: classificationLevel
      version: '0.1.0'
    }
  }
}

@description('Principal id of the assignment managed identity.')
output assignmentPrincipalId string = assignment.identity.principalId

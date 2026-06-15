targetScope = 'subscription'

@description('Deploys Finnish security framework initiatives (Katakri 2020, PiTuKri v1.1 and KriPa pilvipalvelukriteerit) and assigns them to the target subscription at the chosen classification level. Effects are non blocking (Audit, AuditIfNotExists, Manual) by default and can be tightened to Deny per control later.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level the assignments target.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

@description('Azure region for the assignment managed identities, used when remediation policies are added later.')
param location string = deployment().location

module katakriInitiative 'initiatives/katakri-2020/initiative.bicep' = {
  params: {
    classificationLevel: classificationLevel
  }
}

module katakriAssignment 'initiatives/katakri-2020/assignment.bicep' = {
  params: {
    classificationLevel: classificationLevel
    initiativeId: katakriInitiative.outputs.initiativeId
    location: location
  }
}

module pitukriInitiative 'initiatives/pitukri-v11/initiative.bicep' = {
  params: {
    classificationLevel: classificationLevel
  }
}

module pitukriAssignment 'initiatives/pitukri-v11/assignment.bicep' = {
  params: {
    classificationLevel: classificationLevel
    initiativeId: pitukriInitiative.outputs.initiativeId
    location: location
  }
}

module kripaInitiative 'initiatives/kripa-draft/initiative.bicep' = {
  params: {
    classificationLevel: classificationLevel
  }
}

module kripaAssignment 'initiatives/kripa-draft/assignment.bicep' = {
  params: {
    classificationLevel: classificationLevel
    initiativeId: kripaInitiative.outputs.initiativeId
    location: location
  }
}

@description('Resource id of the deployed Katakri 2020 initiative.')
output katakriInitiativeId string = katakriInitiative.outputs.initiativeId

@description('Resource id of the deployed PiTuKri v1.1 initiative.')
output pitukriInitiativeId string = pitukriInitiative.outputs.initiativeId

@description('Resource id of the deployed KriPa pilvipalvelukriteerit initiative.')
output kripaInitiativeId string = kripaInitiative.outputs.initiativeId

@description('Managed identity principal id of the Katakri 2020 assignment.')
output katakriAssignmentPrincipalId string = katakriAssignment.outputs.assignmentPrincipalId

@description('Managed identity principal id of the PiTuKri v1.1 assignment.')
output pitukriAssignmentPrincipalId string = pitukriAssignment.outputs.assignmentPrincipalId

@description('Managed identity principal id of the KriPa assignment.')
output kripaAssignmentPrincipalId string = kripaAssignment.outputs.assignmentPrincipalId

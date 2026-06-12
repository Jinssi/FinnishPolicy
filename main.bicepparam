using './main.bicep'

// Finnish national security classification level for this deployment.
// Allowed values: 'TL IV' (RESTRICTED), 'TL III' (CONFIDENTIAL), 'TL II' (SECRET).
param classificationLevel = 'TL IV'

// Azure region for the assignment managed identities.
param location = 'swedencentral'

targetScope = 'subscription'

@description('Katakri 2020 information assurance initiative. Deploys one custom policy definition per policy relevant control (buckets A and B) and groups them under the Katakri subdivisions. Physical and personnel controls (bucket C) are tracked in the attestation matrix. Technical controls with a clear Azure Resource Manager check evaluate live (Audit or AuditIfNotExists). Controls that depend on Microsoft Entra, Guest Configuration, or organizational evidence use the Manual effect and name the recommended Azure built in policy to wire in.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level that the assignment targets. Drives later tightening of effects from Audit or Manual toward Deny.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

type controlType = {
  @description('Original Katakri control identifier, for example I-06.')
  id: string
  @description('Katakri subdivision: T security management or I information assurance.')
  group: string
  @description('Triage bucket: A policy enforceable or B policy attestable.')
  bucket: string
  @description('Default policy effect for this control.')
  effect: string
  @description('Recommended Azure built in policy or mechanism to extend coverage. Empty when the control evaluates live already.')
  recommended: string
  nameEn: string
  nameFi: string
  descEn: string
  descFi: string
  @description('The Azure Policy rule that evaluates this control.')
  policyRule: object
}

var effectExpression = '[parameters(\'effect\')]'

var manualRule = {
  if: {
    field: 'type'
    exists: 'true'
  }
  then: {
    effect: effectExpression
  }
}

var subnetWithoutNsgRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Network/virtualNetworks/subnets'
      }
      {
        field: 'Microsoft.Network/virtualNetworks/subnets/networkSecurityGroup.id'
        exists: 'false'
      }
    ]
  }
  then: {
    effect: effectExpression
  }
}

var nsgOpenInboundRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Network/networkSecurityGroups/securityRules'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/direction'
        equals: 'Inbound'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/access'
        equals: 'Allow'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix'
        in: [
          '*'
          '0.0.0.0/0'
          'Internet'
        ]
      }
    ]
  }
  then: {
    effect: effectExpression
  }
}

var remoteAccessOpenRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Network/networkSecurityGroups/securityRules'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/direction'
        equals: 'Inbound'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/access'
        equals: 'Allow'
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix'
        in: [
          '*'
          '0.0.0.0/0'
          'Internet'
        ]
      }
      {
        field: 'Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRange'
        in: [
          '22'
          '3389'
          '*'
        ]
      }
    ]
  }
  then: {
    effect: effectExpression
  }
}

var storageTlsRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Storage/storageAccounts'
      }
      {
        anyOf: [
          {
            field: 'Microsoft.Storage/storageAccounts/supportsHttpsTrafficOnly'
            notEquals: 'true'
          }
          {
            field: 'Microsoft.Storage/storageAccounts/minimumTlsVersion'
            notEquals: 'TLS1_2'
          }
        ]
      }
    ]
  }
  then: {
    effect: effectExpression
  }
}

var storageCmkRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Storage/storageAccounts'
      }
      {
        field: 'Microsoft.Storage/storageAccounts/encryption.keySource'
        notEquals: 'Microsoft.Keyvault'
      }
    ]
  }
  then: {
    effect: effectExpression
  }
}

var keyVaultDiagnosticsRule = {
  if: {
    field: 'type'
    equals: 'Microsoft.KeyVault/vaults'
  }
  then: {
    effect: effectExpression
    details: {
      type: 'Microsoft.Insights/diagnosticSettings'
      existenceCondition: {
        field: 'Microsoft.Insights/diagnosticSettings/logs.enabled'
        equals: 'true'
      }
    }
  }
}

var vmAntimalwareRule = {
  if: {
    allOf: [
      {
        field: 'type'
        equals: 'Microsoft.Compute/virtualMachines'
      }
      {
        field: 'Microsoft.Compute/virtualMachines/storageProfile.osDisk.osType'
        equals: 'Windows'
      }
    ]
  }
  then: {
    effect: effectExpression
    details: {
      type: 'Microsoft.Compute/virtualMachines/extensions'
      existenceCondition: {
        allOf: [
          {
            field: 'Microsoft.Compute/virtualMachines/extensions/publisher'
            equals: 'Microsoft.Azure.Security'
          }
          {
            field: 'Microsoft.Compute/virtualMachines/extensions/type'
            equals: 'IaaSAntimalware'
          }
        ]
      }
    }
  }
}

var controls = [
  {
    id: 'T-06', group: 'T', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Purview information protection labeling and resource tagging policies'
    nameEn: 'Asset and classification management', nameFi: 'Suojattavan tiedon ja omaisuuden hallinta'
    descEn: 'Classified assets are identified, labeled, and managed according to their classification level.'
    descFi: 'Suojattava tieto ja omaisuus tunnistetaan, merkitään ja hallitaan luokitustason mukaisesti.'
    policyRule: manualRule
  }
  {
    id: 'T-12', group: 'T', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra ID access reviews'
    nameEn: 'Need to know principle', nameFi: 'Tiedonsaantitarveperiaate'
    descEn: 'Access to classified information is limited to those with a justified need to know.'
    descFi: 'Pääsy luokiteltuun tietoon rajataan niihin, joilla on perusteltu tiedonsaantitarve.'
    policyRule: manualRule
  }
  {
    id: 'T-13', group: 'T', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Privileged Identity Management and access reviews'
    nameEn: 'Access rights management', nameFi: 'Käyttöoikeuksien hallinta'
    descEn: 'Access rights are granted, reviewed, and revoked through a controlled process.'
    descFi: 'Käyttöoikeudet myönnetään, katselmoidaan ja perutaan hallitun prosessin kautta.'
    policyRule: manualRule
  }
  {
    id: 'I-01', group: 'I', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Secure interconnection and network segregation', nameFi: 'Turvallinen yhteenliittäminen ja verkon erottelu'
    descEn: 'Subnets carrying classified information are associated with a network security group.'
    descFi: 'Luokiteltua tietoa välittävät aliverkot on liitetty verkon suojausryhmään.'
    policyRule: subnetWithoutNsgRule
  }
  {
    id: 'I-02', group: 'I', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Boundary protection and firewalls', nameFi: 'Rajapinnan suojaus ja palomuurit'
    descEn: 'Inbound network security group rules do not allow unrestricted access from the Internet.'
    descFi: 'Saapuvat verkon suojausryhmän säännöt eivät salli rajoittamatonta pääsyä internetistä.'
    policyRule: nsgOpenInboundRule
  }
  {
    id: 'I-03', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration network hardening baseline'
    nameEn: 'Network device hardening', nameFi: 'Verkkolaitteiden kovennus'
    descEn: 'Network devices are configured to a hardened secure baseline.'
    descFi: 'Verkkolaitteet konfiguroidaan kovennettuun turvalliseen perustasoon.'
    policyRule: manualRule
  }
  {
    id: 'I-04', group: 'I', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Secure remote access', nameFi: 'Turvallinen etäkäyttö'
    descEn: 'Remote management ports are not exposed to the Internet through network security group rules.'
    descFi: 'Etähallinnan portteja ei altisteta internetiin verkon suojausryhmän säännöillä.'
    policyRule: remoteAccessOpenRule
  }
  {
    id: 'I-05', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration wireless configuration baseline'
    nameEn: 'Wireless network security', nameFi: 'Langattoman verkon turvallisuus'
    descEn: 'Wireless networks are secured or prohibited according to the classification level.'
    descFi: 'Langattomat verkot suojataan tai kielletään luokitustason mukaisesti.'
    policyRule: manualRule
  }
  {
    id: 'I-06', group: 'I', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Encryption of classified data in transit', nameFi: 'Luokitellun tiedon salaus siirrossa'
    descEn: 'Storage accounts enforce secure transfer and a minimum TLS version of 1.2.'
    descFi: 'Tallennustilit edellyttävät suojattua siirtoa ja vähintään TLS versiota 1.2.'
    policyRule: storageTlsRule
  }
  {
    id: 'I-07', group: 'I', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Encryption of classified data at rest', nameFi: 'Luokitellun tiedon salaus levossa'
    descEn: 'Storage accounts use customer managed keys held in a key vault for encryption at rest.'
    descFi: 'Tallennustilit käyttävät avainholvissa säilytettäviä asiakkaan hallitsemia avaimia levossa olevan tiedon salaukseen.'
    policyRule: storageCmkRule
  }
  {
    id: 'I-08', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Key Vault key rotation and purge protection policies'
    nameEn: 'Key management', nameFi: 'Avaintenhallinta'
    descEn: 'Cryptographic keys are generated, stored, rotated, and destroyed securely.'
    descFi: 'Salausavaimet luodaan, säilytetään, kierrätetään ja tuhotaan turvallisesti.'
    policyRule: manualRule
  }
  {
    id: 'I-09', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Conditional Access requiring multifactor authentication'
    nameEn: 'Identification and authentication', nameFi: 'Tunnistaminen ja todentaminen'
    descEn: 'Users and devices are identified and authenticated with strong methods.'
    descFi: 'Käyttäjät ja laitteet tunnistetaan ja todennetaan vahvoilla menetelmillä.'
    policyRule: manualRule
  }
  {
    id: 'I-10', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure built in policy auditing custom subscription owner roles and Entra access reviews'
    nameEn: 'Access control and least privilege', nameFi: 'Pääsynhallinta ja vähimmän oikeuden periaate'
    descEn: 'Authorizations follow least privilege and are enforced technically.'
    descFi: 'Valtuudet noudattavat vähimmän oikeuden periaatetta ja toteutetaan teknisesti.'
    policyRule: manualRule
  }
  {
    id: 'I-11', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Privileged Identity Management'
    nameEn: 'Privileged access management', nameFi: 'Etuoikeutetun pääsyn hallinta'
    descEn: 'Privileged access is limited, time bound, and monitored.'
    descFi: 'Etuoikeutettu pääsy on rajattu, aikasidonnainen ja valvottu.'
    policyRule: manualRule
  }
  {
    id: 'I-12', group: 'I', bucket: 'A', effect: 'AuditIfNotExists', recommended: 'Extend with per service diagnostic setting policies'
    nameEn: 'Audit logging', nameFi: 'Tapahtumien kirjaaminen'
    descEn: 'Key vaults send resource logs to a diagnostic setting so that security events are captured.'
    descFi: 'Avainholvit lähettävät resurssilokit diagnostiikka-asetukseen, jotta turvallisuustapahtumat tallentuvat.'
    policyRule: keyVaultDiagnosticsRule
  }
  {
    id: 'I-13', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Immutable storage and Microsoft Sentinel log review'
    nameEn: 'Log protection and review', nameFi: 'Lokien suojaus ja katselmointi'
    descEn: 'Logs are protected against tampering and reviewed regularly.'
    descFi: 'Lokit suojataan muuttamiselta ja katselmoidaan säännöllisesti.'
    policyRule: manualRule
  }
  {
    id: 'I-14', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration time synchronization baseline'
    nameEn: 'Time synchronization', nameFi: 'Ajan synkronointi'
    descEn: 'Systems synchronize time from a trusted, controlled source.'
    descFi: 'Järjestelmät synkronoivat ajan luotetusta ja hallitusta lähteestä.'
    policyRule: manualRule
  }
  {
    id: 'I-15', group: 'I', bucket: 'A', effect: 'AuditIfNotExists', recommended: ''
    nameEn: 'Malware protection', nameFi: 'Haittaohjelmasuojaus'
    descEn: 'Windows virtual machines have the Microsoft antimalware extension deployed.'
    descFi: 'Windows virtuaalikoneisiin on asennettu Microsoftin haittaohjelmasuojauslaajennus.'
    policyRule: vmAntimalwareRule
  }
  {
    id: 'I-16', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Defender for Cloud vulnerability assessment policies'
    nameEn: 'Vulnerability and patch management', nameFi: 'Haavoittuvuuksien ja päivitysten hallinta'
    descEn: 'Vulnerabilities are identified and remediated through timely patching.'
    descFi: 'Haavoittuvuudet tunnistetaan ja korjataan oikea aikaisella päivittämisellä.'
    policyRule: manualRule
  }
  {
    id: 'I-17', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration security baseline policies'
    nameEn: 'System hardening and secure configuration', nameFi: 'Järjestelmien kovennus ja turvallinen konfigurointi'
    descEn: 'Systems are configured to an approved hardened baseline.'
    descFi: 'Järjestelmät konfiguroidaan hyväksyttyyn kovennettuun perustasoon.'
    policyRule: manualRule
  }
  {
    id: 'I-18', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Azure Backup configuration policies'
    nameEn: 'Backup and recovery', nameFi: 'Varmuuskopiointi ja palautus'
    descEn: 'Data is backed up and recovery is tested at the required interval.'
    descFi: 'Tiedot varmuuskopioidaan ja palautus testataan vaaditulla välillä.'
    policyRule: manualRule
  }
  {
    id: 'I-19', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Defender for Cloud and Microsoft Sentinel onboarding policies'
    nameEn: 'Security monitoring and detection', nameFi: 'Turvallisuusvalvonta ja havaitseminen'
    descEn: 'Security events are monitored and threats are detected continuously.'
    descFi: 'Turvallisuustapahtumia valvotaan ja uhat havaitaan jatkuvasti.'
    policyRule: manualRule
  }
  {
    id: 'I-20', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Secure development lifecycle and change management process evidence'
    nameEn: 'Secure software development and change management', nameFi: 'Turvallinen ohjelmistokehitys ja muutostenhallinta'
    descEn: 'Software is developed and changed through a secure, controlled process.'
    descFi: 'Ohjelmistot kehitetään ja muutetaan turvallisen ja hallitun prosessin kautta.'
    policyRule: manualRule
  }
  {
    id: 'I-21', group: 'I', bucket: 'B', effect: 'Manual', recommended: 'Secure erasure procedure evidence and confirmed resource deletion'
    nameEn: 'Secure disposal of electronic classified information', nameFi: 'Sähköisen luokitellun tiedon turvallinen hävittäminen'
    descEn: 'Electronic classified information is securely erased or destroyed at end of life.'
    descFi: 'Sähköinen luokiteltu tieto poistetaan tai tuhotaan turvallisesti elinkaaren lopussa.'
    policyRule: manualRule
  }
]

resource policyDefinitions 'Microsoft.Authorization/policyDefinitions@2025-01-01' = [
  for c in controls: {
    name: 'katakri2020-${toLower(replace(c.id, '-', ''))}'
    properties: {
      policyType: 'Custom'
      mode: 'All'
      displayName: '${c.id} ${c.nameEn} / ${c.nameFi}'
      description: '${c.descEn} ${c.descFi}'
      metadata: {
        category: 'Katakri 2020'
        frameworkControl: c.id
        subdivision: c.group
        bucket: c.bucket
        recommendedExtension: empty(c.recommended) ? 'Evaluates live' : c.recommended
        version: '1.0.0'
      }
      parameters: {
        effect: {
          type: 'String'
          defaultValue: c.effect
          allowedValues: [
            'Audit'
            'AuditIfNotExists'
            'Deny'
            'Manual'
            'Disabled'
          ]
          metadata: {
            displayName: 'Effect'
            description: 'Effect for this control. Audit and AuditIfNotExists report compliance without blocking. Manual tracks compliance by attestation. Deny blocks non compliant resources and is intended for tightening per classification level.'
          }
        }
      }
      policyRule: c.policyRule
    }
  }
]

resource initiative 'Microsoft.Authorization/policySetDefinitions@2025-01-01' = {
  name: 'katakri-2020'
  properties: {
    policyType: 'Custom'
    displayName: 'Katakri 2020 information assurance / Katakri 2020 tekninen tietoturvallisuus'
    description: 'National security auditing criteria Katakri 2020, policy relevant controls (buckets A and B). Physical and personnel controls are tracked in the attestation matrix. Kansallinen turvallisuusauditointikriteeristö Katakri 2020, Azure Policylla seurattavat vaatimukset. Fyysiset ja henkilöstöön liittyvät vaatimukset seurataan vakuutusmatriisissa.'
    metadata: {
      category: 'Katakri 2020'
      classificationLevel: classificationLevel
      version: '1.0.0'
    }
    policyDefinitionGroups: [
      {
        name: 'T'
        displayName: 'Security management / Turvallisuusjohtaminen'
      }
      {
        name: 'I'
        displayName: 'Information assurance / Tekninen tietoturvallisuus'
      }
    ]
    policyDefinitions: [
      for (c, i) in controls: {
        policyDefinitionId: policyDefinitions[i].id
        policyDefinitionReferenceId: c.id
        groupNames: [
          c.group
        ]
        parameters: {}
      }
    ]
  }
}

@description('Resource id of the Katakri 2020 policy initiative.')
output initiativeId string = initiative.id

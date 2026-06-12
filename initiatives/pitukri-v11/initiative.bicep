targetScope = 'subscription'

@description('PiTuKri v1.1 cloud service information security initiative. Deploys one custom policy definition per policy relevant control (buckets A and B) grouped under the PiTuKri subdivisions. Prerequisites, security management, personnel, and physical controls (bucket C) are tracked in the attestation matrix. Technical controls with a clear Azure Resource Manager check evaluate live (Audit or AuditIfNotExists). Controls that depend on Microsoft Entra, Guest Configuration, or organizational evidence use the Manual effect and name the recommended Azure built in policy to wire in.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level that the assignment targets. Drives later tightening of effects from Audit or Manual toward Deny.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

type controlType = {
  @description('Original PiTuKri requirement card identifier, for example TT-01.')
  id: string
  @description('PiTuKri subdivision code, for example TT, IP, JT, SA, KT, SI, MH, TJ.')
  group: string
  @description('Triage bucket: A policy enforceable or B policy attestable.')
  bucket: string
  @description('Default policy effect for this control.')
  effect: string
  @description('Recommended Azure built in policy or mechanism to extend coverage. Empty when the control evaluates live already.')
  recommended: string
  @description('Cloud service models in scope per PiTuKri Annex 1.')
  serviceScope: string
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
    id: 'TJ-04', group: 'TJ', bucket: 'B', effect: 'Manual', recommended: 'Resource tagging and inventory policies', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Asset management and classification', nameFi: 'Suojattavan omaisuuden hallinta ja luokittelu'
    descEn: 'Protected assets are inventoried, classified, and managed throughout their lifecycle.'
    descFi: 'Suojattava omaisuus inventoidaan, luokitellaan ja hallitaan koko elinkaaren ajan.'
    policyRule: manualRule
  }
  {
    id: 'TT-01', group: 'TT', bucket: 'A', effect: 'Audit', recommended: '', serviceScope: 'IaaS, PaaS'
    nameEn: 'Network security architecture and segregation', nameFi: 'Verkon turvallisuusarkkitehtuuri ja erottelu'
    descEn: 'Subnets are associated with a network security group to enforce segregation.'
    descFi: 'Aliverkot on liitetty verkon suojausryhmään erottelun toteuttamiseksi.'
    policyRule: subnetWithoutNsgRule
  }
  {
    id: 'TT-02', group: 'TT', bucket: 'A', effect: 'Audit', recommended: '', serviceScope: 'IaaS, PaaS'
    nameEn: 'Boundary protection and traffic filtering', nameFi: 'Rajapinnan suojaus ja liikenteen suodatus'
    descEn: 'Inbound network security group rules do not allow unrestricted access from the Internet.'
    descFi: 'Saapuvat verkon suojausryhmän säännöt eivät salli rajoittamatonta pääsyä internetistä.'
    policyRule: nsgOpenInboundRule
  }
  {
    id: 'IP-01', group: 'IP', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Conditional Access requiring multifactor authentication', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Identification and authentication', nameFi: 'Tunnistaminen ja todentaminen'
    descEn: 'Users and services are identified and authenticated with strong methods.'
    descFi: 'Käyttäjät ja palvelut tunnistetaan ja todennetaan vahvoilla menetelmillä.'
    policyRule: manualRule
  }
  {
    id: 'IP-02', group: 'IP', bucket: 'B', effect: 'Manual', recommended: 'Azure built in policy auditing custom owner roles and Entra access reviews', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Access control and least privilege', nameFi: 'Pääsynhallinta ja vähimmän oikeuden periaate'
    descEn: 'Access follows least privilege and is enforced and reviewed.'
    descFi: 'Pääsy noudattaa vähimmän oikeuden periaatetta ja se toteutetaan ja katselmoidaan.'
    policyRule: manualRule
  }
  {
    id: 'IP-03', group: 'IP', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Privileged Identity Management', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Privileged access management', nameFi: 'Etuoikeutetun pääsyn hallinta'
    descEn: 'Privileged access is limited, time bound, and monitored.'
    descFi: 'Etuoikeutettu pääsy on rajattu, aikasidonnainen ja valvottu.'
    policyRule: manualRule
  }
  {
    id: 'JT-01', group: 'JT', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration security baseline policies', serviceScope: 'IaaS, PaaS'
    nameEn: 'Secure configuration and hardening', nameFi: 'Turvallinen konfigurointi ja kovennus'
    descEn: 'Systems are configured to an approved hardened baseline.'
    descFi: 'Järjestelmät konfiguroidaan hyväksyttyyn kovennettuun perustasoon.'
    policyRule: manualRule
  }
  {
    id: 'JT-02', group: 'JT', bucket: 'A', effect: 'AuditIfNotExists', recommended: '', serviceScope: 'IaaS, PaaS'
    nameEn: 'Malware protection', nameFi: 'Haittaohjelmasuojaus'
    descEn: 'Windows virtual machines have the Microsoft antimalware extension deployed.'
    descFi: 'Windows virtuaalikoneisiin on asennettu Microsoftin haittaohjelmasuojauslaajennus.'
    policyRule: vmAntimalwareRule
  }
  {
    id: 'JT-03', group: 'JT', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Defender for Cloud vulnerability assessment policies', serviceScope: 'IaaS, PaaS'
    nameEn: 'Vulnerability and patch management', nameFi: 'Haavoittuvuuksien ja päivitysten hallinta'
    descEn: 'Vulnerabilities are identified and remediated through timely patching.'
    descFi: 'Haavoittuvuudet tunnistetaan ja korjataan oikea aikaisella päivittämisellä.'
    policyRule: manualRule
  }
  {
    id: 'JT-04', group: 'JT', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Defender for Cloud and Azure Monitor onboarding policies', serviceScope: 'IaaS, PaaS'
    nameEn: 'System monitoring', nameFi: 'Järjestelmien valvonta'
    descEn: 'System health and security are monitored continuously.'
    descFi: 'Järjestelmien tilaa ja turvallisuutta valvotaan jatkuvasti.'
    policyRule: manualRule
  }
  {
    id: 'JT-05', group: 'JT', bucket: 'B', effect: 'Manual', recommended: 'Azure Backup configuration policies', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Backup and recovery', nameFi: 'Varmuuskopiointi ja palautus'
    descEn: 'Data is backed up and recovery is tested at the required interval.'
    descFi: 'Tiedot varmuuskopioidaan ja palautus testataan vaaditulla välillä.'
    policyRule: manualRule
  }
  {
    id: 'SA-01', group: 'SA', bucket: 'A', effect: 'Audit', recommended: '', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Encryption in transit', nameFi: 'Salaus siirrossa'
    descEn: 'Storage accounts enforce secure transfer and a minimum TLS version of 1.2.'
    descFi: 'Tallennustilit edellyttävät suojattua siirtoa ja vähintään TLS versiota 1.2.'
    policyRule: storageTlsRule
  }
  {
    id: 'SA-02', group: 'SA', bucket: 'A', effect: 'Audit', recommended: '', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Encryption at rest', nameFi: 'Salaus levossa'
    descEn: 'Storage accounts use customer managed keys held in a key vault for encryption at rest.'
    descFi: 'Tallennustilit käyttävät avainholvissa säilytettäviä asiakkaan hallitsemia avaimia levossa olevan tiedon salaukseen.'
    policyRule: storageCmkRule
  }
  {
    id: 'SA-03', group: 'SA', bucket: 'B', effect: 'Manual', recommended: 'Azure Key Vault key rotation and purge protection policies', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Key management', nameFi: 'Avaintenhallinta'
    descEn: 'Cryptographic keys are generated, stored, rotated, and destroyed securely.'
    descFi: 'Salausavaimet luodaan, säilytetään, kierrätetään ja tuhotaan turvallisesti.'
    policyRule: manualRule
  }
  {
    id: 'KT-01', group: 'KT', bucket: 'A', effect: 'AuditIfNotExists', recommended: 'Extend with per service diagnostic setting policies', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Audit logging', nameFi: 'Tapahtumien kirjaaminen'
    descEn: 'Key vaults send resource logs to a diagnostic setting so that security events are captured.'
    descFi: 'Avainholvit lähettävät resurssilokit diagnostiikka-asetukseen, jotta turvallisuustapahtumat tallentuvat.'
    policyRule: keyVaultDiagnosticsRule
  }
  {
    id: 'KT-02', group: 'KT', bucket: 'B', effect: 'Manual', recommended: 'Log retention and Microsoft Sentinel review', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Log management and review', nameFi: 'Lokien hallinta ja katselmointi'
    descEn: 'Logs are retained, protected, and reviewed regularly.'
    descFi: 'Lokit säilytetään, suojataan ja katselmoidaan säännöllisesti.'
    policyRule: manualRule
  }
  {
    id: 'KT-03', group: 'KT', bucket: 'B', effect: 'Manual', recommended: 'Change management process evidence', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Change management', nameFi: 'Muutostenhallinta'
    descEn: 'Changes are planned, approved, and recorded through a controlled process.'
    descFi: 'Muutokset suunnitellaan, hyväksytään ja kirjataan hallitun prosessin kautta.'
    policyRule: manualRule
  }
  {
    id: 'KT-04', group: 'KT', bucket: 'B', effect: 'Manual', recommended: 'Capacity and availability monitoring evidence', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Capacity and availability management', nameFi: 'Kapasiteetin ja saatavuuden hallinta'
    descEn: 'Capacity and availability are planned and monitored against requirements.'
    descFi: 'Kapasiteettia ja saatavuutta suunnitellaan ja valvotaan vaatimuksia vasten.'
    policyRule: manualRule
  }
  {
    id: 'SI-01', group: 'SI', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Sentinel incident response and automation', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Incident detection and response', nameFi: 'Poikkeamien havaitseminen ja reagointi'
    descEn: 'Security incidents are detected and responded to through a defined process.'
    descFi: 'Turvallisuuspoikkeamat havaitaan ja niihin reagoidaan määritellyn prosessin kautta.'
    policyRule: manualRule
  }
  {
    id: 'SI-02', group: 'SI', bucket: 'B', effect: 'Manual', recommended: 'Authority reporting procedure and forensic evidence preservation', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Incident reporting and forensics', nameFi: 'Poikkeamien raportointi ja forensiikka'
    descEn: 'Incidents are reported to authorities and evidence is preserved for forensics.'
    descFi: 'Poikkeamat raportoidaan viranomaisille ja todistusaineisto säilytetään forensiikkaa varten.'
    policyRule: manualRule
  }
  {
    id: 'MH-01', group: 'MH', bucket: 'B', effect: 'Manual', recommended: 'Secure erasure procedure evidence and confirmed resource deletion', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Secure data deletion on decommissioning', nameFi: 'Tietojen turvallinen poisto käytöstä poistettaessa'
    descEn: 'Data is securely deleted when services or assets are decommissioned.'
    descFi: 'Tiedot poistetaan turvallisesti, kun palvelut tai omaisuus poistetaan käytöstä.'
    policyRule: manualRule
  }
  {
    id: 'MH-02', group: 'MH', bucket: 'B', effect: 'Manual', recommended: 'Asset return and certified destruction records', serviceScope: 'IaaS, PaaS, SaaS'
    nameEn: 'Return or destruction of assets and media', nameFi: 'Omaisuuden ja median palautus tai tuhoaminen'
    descEn: 'Assets and media are returned or destroyed securely at end of service.'
    descFi: 'Omaisuus ja media palautetaan tai tuhotaan turvallisesti palvelun päättyessä.'
    policyRule: manualRule
  }
]

resource policyDefinitions 'Microsoft.Authorization/policyDefinitions@2025-01-01' = [
  for c in controls: {
    name: 'pitukri11-${toLower(replace(c.id, '-', ''))}'
    properties: {
      policyType: 'Custom'
      mode: 'All'
      displayName: '${c.id} ${c.nameEn} / ${c.nameFi}'
      description: '${c.descEn} ${c.descFi}'
      metadata: {
        category: 'PiTuKri v1.1'
        frameworkControl: c.id
        subdivision: c.group
        bucket: c.bucket
        serviceScope: c.serviceScope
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
  name: 'pitukri-v11'
  properties: {
    policyType: 'Custom'
    displayName: 'PiTuKri v1.1 cloud service information security / PiTuKri v1.1 pilvipalveluiden tietoturvallisuus'
    description: 'Criteria for assessing the information security of cloud services PiTuKri v1.1, policy relevant controls (buckets A and B). Prerequisites, security management, personnel, and physical controls are tracked in the attestation matrix. Pilvipalveluiden turvallisuuden arviointikriteeristö PiTuKri v1.1, Azure Policylla seurattavat vaatimukset. Edellytykset, turvallisuusjohtaminen, henkilöstö ja fyysinen turvallisuus seurataan vakuutusmatriisissa.'
    metadata: {
      category: 'PiTuKri v1.1'
      classificationLevel: classificationLevel
      version: '1.0.0'
    }
    policyDefinitionGroups: [
      {
        name: 'TJ'
        displayName: 'Security management / Turvallisuusjohtaminen'
      }
      {
        name: 'TT'
        displayName: 'Communications and network security / Tietoliikenneturvallisuus'
      }
      {
        name: 'IP'
        displayName: 'Identity and access management / Identiteetin ja pääsynhallinta'
      }
      {
        name: 'JT'
        displayName: 'System security / Järjestelmäturvallisuus'
      }
      {
        name: 'SA'
        displayName: 'Encryption / Salaus'
      }
      {
        name: 'KT'
        displayName: 'Operations security / Käytön turvallisuus'
      }
      {
        name: 'SI'
        displayName: 'Incident management / Poikkeamanhallinta'
      }
      {
        name: 'MH'
        displayName: 'Decommissioning / Käytöstä poisto'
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

@description('Resource id of the PiTuKri v1.1 policy initiative.')
output initiativeId string = initiative.id

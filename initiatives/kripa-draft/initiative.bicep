targetScope = 'subscription'

@description('KriPa pilvipalvelukriteerit (luonnos) initiative. Deploys one custom policy definition per policy relevant control (buckets A and B) grouped under the KriPa subdivisions. Physical, personnel, and purely organisational controls (bucket C) are tracked in the attestation matrix. Technical controls with a clear Azure Resource Manager check evaluate live (Audit or AuditIfNotExists). Controls that depend on Microsoft Entra, Guest Configuration, or organizational evidence use the Manual effect and name the recommended Azure built in policy to wire in. Based on KriPa draft 18.12.2025.')
metadata author = 'FinnishPolicy'

@description('Finnish national security classification level that the assignment targets. Drives later tightening of effects from Audit or Manual toward Deny.')
@allowed([
  'TL IV'
  'TL III'
  'TL II'
])
param classificationLevel string = 'TL IV'

type controlType = {
  @description('Original KriPa control identifier, for example CKM-02.')
  id: string
  @description('KriPa subdivision code, for example OIS, ISP, RM, HR, AM, PS, OPS, IAM, CKM, CS, PI, CCM, DEV, PM, IM, BC, CO, UDL, PSS, EM.')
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

// ──────────────────────────────────────────────────────────────────────────────
// Controls
// ──────────────────────────────────────────────────────────────────────────────

var controls = [
  // ── 5.1 Organisation of Information Security ───────────────────────────────
  {
    id: 'OIS-01', group: 'OIS', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Purview Compliance Manager'
    nameEn: 'Information Security Management System', nameFi: 'Tietoturvallisuuden hallintajärjestelmä'
    descEn: 'The SP operates an Information Security Management System covering organisational units, locations and processes for the service.'
    descFi: 'Palveluntarjoaja ylläpitää tietoturvallisuuden hallintajärjestelmää, joka kattaa palvelun organisaatioyksiköt, sijainnit ja prosessit.'
    policyRule: manualRule
  }
  {
    id: 'OIS-02', group: 'OIS', bucket: 'B', effect: 'Manual', recommended: 'Organisational role assignment evidence'
    nameEn: 'Internal organisation of security', nameFi: 'Turvallisuuden sisäinen organisointi'
    descEn: 'Organizational structures are implemented to define, set up and control information security.'
    descFi: 'Organisaatiorakenteet on toteutettu tietoturvallisuuden määrittelyyn, käyttöönottoon ja valvontaan.'
    policyRule: manualRule
  }
  {
    id: 'OIS-03', group: 'OIS', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Privileged Identity Management and separation of duties evidence'
    nameEn: 'Segregation of Duties', nameFi: 'Tehtävien eriyttäminen'
    descEn: 'Conflicting tasks and responsibilities are separated to reduce the risk of unauthorised or unintended changes or misuse.'
    descFi: 'Ristiriitaiset tehtävät ja vastuut eriytetään luvattomien tai tahattomien muutosten tai väärinkäytön riskin vähentämiseksi.'
    policyRule: manualRule
  }

  // ── 5.2 Information Security Policies ──────────────────────────────────────
  {
    id: 'ISP-01', group: 'ISP', bucket: 'B', effect: 'Manual', recommended: 'Information security policy documentation evidence'
    nameEn: 'Information Security Policy', nameFi: 'Tietoturvapolitiikka'
    descEn: 'Top management has adopted an information security policy providing a statement of management intent, direction and commitment.'
    descFi: 'Ylin johto on hyväksynyt tietoturvapolitiikan, jossa ilmaistaan johdon tahto, suunta ja sitoutuminen.'
    policyRule: manualRule
  }
  {
    id: 'ISP-02', group: 'ISP', bucket: 'B', effect: 'Manual', recommended: 'Topic-specific policy and procedure documentation'
    nameEn: 'Topic-Specific Policies and Procedures', nameFi: 'Aihekohtaiset politiikat ja menettelyt'
    descEn: 'Topic-specific policies and procedures are defined and documented to cover all information security aspects of the service.'
    descFi: 'Aihekohtaiset politiikat ja menettelyt on määritelty ja dokumentoitu kattamaan kaikki palvelun tietoturvallisuusnäkökohdat.'
    policyRule: manualRule
  }
  {
    id: 'ISP-03', group: 'ISP', bucket: 'B', effect: 'Manual', recommended: 'Exception handling and risk acceptance documentation'
    nameEn: 'Exceptions', nameFi: 'Poikkeukset'
    descEn: 'Exceptions to the policies and procedures for information security are documented.'
    descFi: 'Poikkeukset tietoturvallisuuden politiikoista ja menettelyistä dokumentoidaan.'
    policyRule: manualRule
  }

  // ── 5.3 Risk Management ────────────────────────────────────────────────────
  {
    id: 'RM-01', group: 'RM', bucket: 'B', effect: 'Manual', recommended: 'Risk management framework and methodology documentation'
    nameEn: 'Risk Management Policy', nameFi: 'Riskienhallintapolitiikka'
    descEn: 'Policies and procedures for risk management are defined and implemented covering the service.'
    descFi: 'Riskienhallinnan politiikat ja menettelyt on määritelty ja toteutettu kattamaan palvelu.'
    policyRule: manualRule
  }
  {
    id: 'RM-02', group: 'RM', bucket: 'B', effect: 'Manual', recommended: 'Risk assessment reports and risk register'
    nameEn: 'Risk Assessment Implementation', nameFi: 'Riskiarvioinnin toteuttaminen'
    descEn: 'Risk assessments are performed regularly and when significant changes occur.'
    descFi: 'Riskiarvioinnit suoritetaan säännöllisesti ja merkittävien muutosten yhteydessä.'
    policyRule: manualRule
  }
  {
    id: 'RM-03', group: 'RM', bucket: 'B', effect: 'Manual', recommended: 'Risk treatment plan documentation'
    nameEn: 'Risk Treatment Implementation', nameFi: 'Riskien käsittelyn toteuttaminen'
    descEn: 'Identified risks are treated with appropriate measures and residual risks are accepted.'
    descFi: 'Tunnistetut riskit käsitellään asianmukaisin toimenpitein ja jäännösriskit hyväksytään.'
    policyRule: manualRule
  }

  // ── 5.4 Human Resources ────────────────────────────────────────────────────
  {
    id: 'HR-01', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'HR security policy documentation'
    nameEn: 'Human Resource Policies', nameFi: 'Henkilöstöturvallisuuspolitiikat'
    descEn: 'Policies and procedures are defined and implemented to ensure personnel security throughout the employment lifecycle.'
    descFi: 'Politiikat ja menettelyt on määritelty ja toteutettu henkilöstöturvallisuuden varmistamiseksi koko työsuhteen elinkaaren ajan.'
    policyRule: manualRule
  }
  {
    id: 'HR-02', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'Background check and competence verification records'
    nameEn: 'Verification of Competence and Trustworthiness', nameFi: 'Pätevyyden ja luotettavuuden todentaminen'
    descEn: 'Competence and trustworthiness of personnel are verified before granting access to the service.'
    descFi: 'Henkilöstön pätevyys ja luotettavuus todennetaan ennen palveluun pääsyn myöntämistä.'
    policyRule: manualRule
  }
  {
    id: 'HR-03', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'Employment terms and conditions documentation'
    nameEn: 'Personnel Terms and Conditions', nameFi: 'Henkilöstön ehdot ja edellytykset'
    descEn: 'Terms and conditions of engagement include security responsibilities.'
    descFi: 'Palvelussuhteen ehdoissa ja edellytyksissä on huomioitu turvallisuusvastuut.'
    policyRule: manualRule
  }
  {
    id: 'HR-04', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'Security awareness training records'
    nameEn: 'Security Awareness and Training', nameFi: 'Turvallisuustietoisuus ja koulutus'
    descEn: 'Personnel receive appropriate security awareness education and training.'
    descFi: 'Henkilöstö saa asianmukaista turvallisuustietoisuuskoulutusta.'
    policyRule: manualRule
  }
  {
    id: 'HR-05', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'Offboarding and access revocation process documentation'
    nameEn: 'Termination or Change in Engagement', nameFi: 'Palvelussuhteen päättyminen tai muutos'
    descEn: 'Access rights and assets are managed when personnel leave or change roles.'
    descFi: 'Käyttöoikeudet ja omaisuus hallitaan henkilöstön lähtiessä tai vaihtaessa roolia.'
    policyRule: manualRule
  }
  {
    id: 'HR-06', group: 'HR', bucket: 'B', effect: 'Manual', recommended: 'Confidentiality agreement templates and records'
    nameEn: 'Confidentiality Agreements', nameFi: 'Salassapitosopimukset'
    descEn: 'Confidentiality agreements are established with personnel and third parties as required.'
    descFi: 'Salassapitosopimukset tehdään henkilöstön ja kolmansien osapuolten kanssa tarvittaessa.'
    policyRule: manualRule
  }

  // ── 5.5 Asset Management ───────────────────────────────────────────────────
  {
    id: 'AM-01', group: 'AM', bucket: 'B', effect: 'Manual', recommended: 'Resource tagging and inventory policies'
    nameEn: 'Asset Inventory', nameFi: 'Omaisuusluettelo'
    descEn: 'Assets associated with the service are inventoried and managed throughout their lifecycle.'
    descFi: 'Palveluun liittyvä omaisuus inventoidaan ja hallitaan koko elinkaaren ajan.'
    policyRule: manualRule
  }
  {
    id: 'AM-02', group: 'AM', bucket: 'B', effect: 'Manual', recommended: 'Acceptable use policy documentation'
    nameEn: 'Acceptable Use and Safe Handling of Assets', nameFi: 'Omaisuuden hyväksyttävä käyttö ja turvallinen käsittely'
    descEn: 'Rules for acceptable use and safe handling of assets are defined and implemented.'
    descFi: 'Omaisuuden hyväksyttävän käytön ja turvallisen käsittelyn säännöt on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'AM-03', group: 'AM', bucket: 'B', effect: 'Manual', recommended: 'Commissioning and decommissioning process documentation'
    nameEn: 'Commissioning and Decommissioning', nameFi: 'Käyttöönotto ja käytöstä poisto'
    descEn: 'Procedures for secure commissioning and decommissioning of assets are defined and implemented.'
    descFi: 'Menettelyt omaisuuden turvalliseen käyttöönottoon ja käytöstä poistoon on määritelty ja toteutettu.'
    policyRule: manualRule
  }

  // ── 5.6 Physical Security ──────────────────────────────────────────────────
  {
    id: 'PS-01', group: 'PS', bucket: 'B', effect: 'Manual', recommended: 'Physical security perimeter documentation and audit records'
    nameEn: 'Physical Security Perimeters', nameFi: 'Fyysisen turvallisuuden kehät'
    descEn: 'Physical security perimeters are defined and implemented to protect areas containing the service infrastructure.'
    descFi: 'Fyysisen turvallisuuden kehät on määritelty ja toteutettu suojaamaan palveluinfrastruktuurin sisältäviä alueita.'
    policyRule: manualRule
  }
  {
    id: 'PS-02', group: 'PS', bucket: 'B', effect: 'Manual', recommended: 'Physical access control logs and monitoring records'
    nameEn: 'Physical Site Access Control', nameFi: 'Fyysisen pääsyn hallinta'
    descEn: 'Physical access to service areas is controlled and monitored.'
    descFi: 'Fyysinen pääsy palvelualueille on hallittua ja valvottua.'
    policyRule: manualRule
  }
  {
    id: 'PS-03', group: 'PS', bucket: 'B', effect: 'Manual', recommended: 'Working procedures for non-public areas'
    nameEn: 'Working in Non-public Areas', nameFi: 'Työskentely ei-julkisilla alueilla'
    descEn: 'Procedures for working in non-public areas are defined and implemented.'
    descFi: 'Menettelyt työskentelylle ei-julkisilla alueilla on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'PS-04', group: 'PS', bucket: 'B', effect: 'Manual', recommended: 'Equipment protection and maintenance records'
    nameEn: 'Equipment Protection', nameFi: 'Laitesuojaus'
    descEn: 'Equipment is protected against physical and environmental threats.'
    descFi: 'Laitteet suojataan fyysisiltä ja ympäristöuhkilta.'
    policyRule: manualRule
  }
  {
    id: 'PS-05', group: 'PS', bucket: 'B', effect: 'Manual', recommended: 'Environmental threat protection measures and testing records'
    nameEn: 'Protection against External and Environmental Threats', nameFi: 'Suojaus ulkoisia ja ympäristöuhkia vastaan'
    descEn: 'Protection against external and environmental threats is designed and implemented.'
    descFi: 'Suojaus ulkoisia ja ympäristöuhkia vastaan on suunniteltu ja toteutettu.'
    policyRule: manualRule
  }

  // ── 5.7 Operational Security ───────────────────────────────────────────────
  {
    id: 'OPS-01', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Azure Monitor autoscale and capacity monitoring policies'
    nameEn: 'Capacity Management', nameFi: 'Kapasiteetinhallinta'
    descEn: 'Resource usage is planned, monitored and controlled to ensure required capacity.'
    descFi: 'Resurssien käyttöä suunnitellaan, valvotaan ja hallitaan vaaditun kapasiteetin varmistamiseksi.'
    policyRule: manualRule
  }
  {
    id: 'OPS-02', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Malware protection policy documentation'
    nameEn: 'Protection against Malware – Policies', nameFi: 'Haittaohjelmasuojaus – politiikat'
    descEn: 'Policies for malware protection are defined, documented and implemented.'
    descFi: 'Haittaohjelmasuojauksen politiikat on määritelty, dokumentoitu ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'OPS-03', group: 'OPS', bucket: 'A', effect: 'AuditIfNotExists', recommended: ''
    nameEn: 'Protection against Malware – Implementation', nameFi: 'Haittaohjelmasuojaus – toteutus'
    descEn: 'Windows virtual machines have the Microsoft antimalware extension deployed.'
    descFi: 'Windows-virtuaalikoneisiin on asennettu Microsoftin haittaohjelmasuojauslaajennus.'
    policyRule: vmAntimalwareRule
  }
  {
    id: 'OPS-04', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Azure Backup configuration policies'
    nameEn: 'Data Backup and Recovery', nameFi: 'Tietojen varmuuskopiointi ja palautus'
    descEn: 'Data is backed up and recovery is tested at the required interval.'
    descFi: 'Tiedot varmuuskopioidaan ja palautus testataan vaaditulla välillä.'
    policyRule: manualRule
  }
  {
    id: 'OPS-06', group: 'OPS', bucket: 'A', effect: 'AuditIfNotExists', recommended: 'Extend with per service diagnostic setting policies'
    nameEn: 'Logging and Monitoring – Identification of Events', nameFi: 'Lokitus ja valvonta – tapahtumien tunnistaminen'
    descEn: 'Key vaults send resource logs to a diagnostic setting so that security events are captured.'
    descFi: 'Avainholvit lähettävät resurssilokit diagnostiikka-asetukseen, jotta turvallisuustapahtumat tallentuvat.'
    policyRule: keyVaultDiagnosticsRule
  }
  {
    id: 'OPS-07', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Log retention and immutable storage policies'
    nameEn: 'Logging and Monitoring – Access, Storage and Deletion', nameFi: 'Lokitus ja valvonta – pääsy, tallennus ja poisto'
    descEn: 'Logs are stored securely with controlled access and deletion.'
    descFi: 'Lokit tallennetaan turvallisesti hallituin pääsy- ja poistomenettelyin.'
    policyRule: manualRule
  }
  {
    id: 'OPS-08', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Log attribution and identity correlation evidence'
    nameEn: 'Logging and Monitoring – Attribution', nameFi: 'Lokitus ja valvonta – kohdistaminen'
    descEn: 'Log entries can be attributed to individual users or system components.'
    descFi: 'Lokimerkinnät voidaan kohdistaa yksittäisiin käyttäjiin tai järjestelmäkomponentteihin.'
    policyRule: manualRule
  }
  {
    id: 'OPS-09', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Logging configuration baseline and monitoring evidence'
    nameEn: 'Logging and Monitoring – Configuration', nameFi: 'Lokitus ja valvonta – konfigurointi'
    descEn: 'Logging is configured to capture security relevant events across all service components.'
    descFi: 'Lokitus on konfiguroitu tallentamaan turvallisuuden kannalta merkitykselliset tapahtumat kaikista palvelukomponenteista.'
    policyRule: manualRule
  }
  {
    id: 'OPS-10', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Log availability monitoring and alerting evidence'
    nameEn: 'Logging and Monitoring – Availability', nameFi: 'Lokitus ja valvonta – saatavuus'
    descEn: 'Logging and monitoring infrastructure is available and its availability is monitored.'
    descFi: 'Lokitus- ja valvontainfrastruktuuri on käytettävissä ja sen saatavuutta valvotaan.'
    policyRule: manualRule
  }
  {
    id: 'OPS-11', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Vulnerability management policy documentation'
    nameEn: 'Managing Vulnerabilities – Policies', nameFi: 'Haavoittuvuuksien hallinta – politiikat'
    descEn: 'Policies for managing vulnerabilities, malfunctions and errors are defined and implemented.'
    descFi: 'Haavoittuvuuksien, toimintahäiriöiden ja virheiden hallinnan politiikat on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'OPS-12', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Vulnerability register and tracking evidence'
    nameEn: 'Managing Vulnerabilities – Online Registers', nameFi: 'Haavoittuvuuksien hallinta – rekisterit'
    descEn: 'Online registers of vulnerabilities and patches are maintained and monitored.'
    descFi: 'Haavoittuvuuksien ja korjausten rekistereitä ylläpidetään ja valvotaan.'
    policyRule: manualRule
  }
  {
    id: 'OPS-13', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Defender for Cloud vulnerability assessment policies'
    nameEn: 'Managing Vulnerabilities – Vulnerability Identification', nameFi: 'Haavoittuvuuksien hallinta – tunnistaminen'
    descEn: 'Vulnerabilities are identified through scanning and assessment.'
    descFi: 'Haavoittuvuudet tunnistetaan skannauksen ja arvioinnin avulla.'
    policyRule: manualRule
  }
  {
    id: 'OPS-14', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Vulnerability metrics and remediation tracking evidence'
    nameEn: 'Managing Vulnerabilities – Measurements and Assessments', nameFi: 'Haavoittuvuuksien hallinta – mittaukset ja arvioinnit'
    descEn: 'Vulnerabilities are assessed, prioritized and remediated in a timely manner.'
    descFi: 'Haavoittuvuudet arvioidaan, priorisoidaan ja korjataan oikea-aikaisesti.'
    policyRule: manualRule
  }
  {
    id: 'OPS-15', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration security baseline policies'
    nameEn: 'Managing Vulnerabilities – System Hardening', nameFi: 'Haavoittuvuuksien hallinta – järjestelmien kovennus'
    descEn: 'Systems are configured to an approved hardened baseline.'
    descFi: 'Järjestelmät konfiguroidaan hyväksyttyyn kovennettuun perustasoon.'
    policyRule: manualRule
  }
  {
    id: 'OPS-16', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Resource isolation and tenant separation evidence'
    nameEn: 'Separation of Datasets in the Cloud Infrastructure', nameFi: 'Tietoaineistojen erottelu pilvi-infrastruktuurissa'
    descEn: 'Datasets of different SCs are logically or physically separated in the cloud infrastructure.'
    descFi: 'Eri asiakkaiden tietoaineistot eriytetään loogisesti tai fyysisesti pilvi-infrastruktuurissa.'
    policyRule: manualRule
  }
  {
    id: 'OPS-17', group: 'OPS', bucket: 'B', effect: 'Manual', recommended: 'Azure Machine Configuration time synchronization baseline'
    nameEn: 'Clock synchronization', nameFi: 'Ajan synkronointi'
    descEn: 'Systems synchronize time from a trusted and controlled source.'
    descFi: 'Järjestelmät synkronoivat ajan luotetusta ja hallitusta lähteestä.'
    policyRule: manualRule
  }

  // ── 5.8 Identity, Authentication and Access Control Management ─────────────
  {
    id: 'IAM-01', group: 'IAM', bucket: 'B', effect: 'Manual', recommended: 'Identity and access management policy documentation'
    nameEn: 'Policies for identity, authentication and access control management', nameFi: 'Identiteetin, todennuksen ja pääsynhallinnan politiikat'
    descEn: 'Policies and procedures for identity, authentication and access control management are defined and implemented.'
    descFi: 'Identiteetin, todennuksen ja pääsynhallinnan politiikat ja menettelyt on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'IAM-02', group: 'IAM', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra ID identity lifecycle management'
    nameEn: 'Management of Identities', nameFi: 'Identiteettien hallinta'
    descEn: 'Identities are managed throughout their lifecycle with provisioning, review and deprovisioning.'
    descFi: 'Identiteettejä hallitaan koko elinkaaren ajan käyttöönottamalla, katselmoimalla ja poistamalla.'
    policyRule: manualRule
  }
  {
    id: 'IAM-03', group: 'IAM', bucket: 'B', effect: 'Manual', recommended: 'Azure built in policy auditing custom owner roles and Entra access reviews'
    nameEn: 'Management of Access Rights', nameFi: 'Käyttöoikeuksien hallinta'
    descEn: 'Access rights are granted, reviewed and revoked through a controlled process following least privilege.'
    descFi: 'Käyttöoikeudet myönnetään, katselmoidaan ja perutaan hallitun prosessin kautta vähimmän oikeuden periaatetta noudattaen.'
    policyRule: manualRule
  }
  {
    id: 'IAM-04', group: 'IAM', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Entra Conditional Access requiring multifactor authentication'
    nameEn: 'Authentication Mechanisms', nameFi: 'Todennusmekanismit'
    descEn: 'Strong authentication mechanisms are implemented for users and services.'
    descFi: 'Vahvat todennusmekanismit on toteutettu käyttäjille ja palveluille.'
    policyRule: manualRule
  }
  {
    id: 'IAM-05', group: 'IAM', bucket: 'B', effect: 'Manual', recommended: 'Credential strength and rotation policies'
    nameEn: 'Protection and Strength of Credentials', nameFi: 'Tunnistetietojen suojaus ja vahvuus'
    descEn: 'Credentials are protected and meet strength requirements.'
    descFi: 'Tunnistetiedot suojataan ja ne täyttävät vahvuusvaatimukset.'
    policyRule: manualRule
  }
  {
    id: 'IAM-06', group: 'IAM', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'General Access Restrictions', nameFi: 'Yleiset pääsyrajoitukset'
    descEn: 'Remote management ports are not exposed to the Internet through network security group rules.'
    descFi: 'Etähallinnan portteja ei altisteta internetiin verkon suojausryhmän säännöillä.'
    policyRule: remoteAccessOpenRule
  }

  // ── 5.9 Cryptography and Key Management ────────────────────────────────────
  {
    id: 'CKM-01', group: 'CKM', bucket: 'B', effect: 'Manual', recommended: 'Cryptography and key management policy documentation'
    nameEn: 'Policies for the Use of Cryptography and Key Management', nameFi: 'Salauksen ja avaintenhallinnan politiikat'
    descEn: 'Policies for the use of cryptographic controls and key management are defined and implemented.'
    descFi: 'Salausmenetelmien ja avaintenhallinnan politiikat on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'CKM-02', group: 'CKM', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Encryption of Data in transit', nameFi: 'Tiedon salaus siirrossa'
    descEn: 'Storage accounts enforce secure transfer and a minimum TLS version of 1.2.'
    descFi: 'Tallennustilit edellyttävät suojattua siirtoa ja vähintään TLS-versiota 1.2.'
    policyRule: storageTlsRule
  }
  {
    id: 'CKM-03', group: 'CKM', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Encryption of Data at Rest', nameFi: 'Tiedon salaus levossa'
    descEn: 'Storage accounts use customer managed keys held in a key vault for encryption at rest.'
    descFi: 'Tallennustilit käyttävät avainholvissa säilytettäviä asiakkaan hallitsemia avaimia levossa olevan tiedon salaukseen.'
    policyRule: storageCmkRule
  }
  {
    id: 'CKM-04', group: 'CKM', bucket: 'B', effect: 'Manual', recommended: 'Azure Key Vault key rotation and purge protection policies'
    nameEn: 'Secure Key Management', nameFi: 'Turvallinen avaintenhallinta'
    descEn: 'Cryptographic keys are generated, stored, rotated, and destroyed securely.'
    descFi: 'Salausavaimet luodaan, säilytetään, kierrätetään ja tuhotaan turvallisesti.'
    policyRule: manualRule
  }
  {
    id: 'CKM-05', group: 'CKM', bucket: 'B', effect: 'Manual', recommended: 'Cryptographic product evaluation and approval records'
    nameEn: 'Acquirement and development of cryptographic products', nameFi: 'Salaustuotteiden hankinta ja kehittäminen'
    descEn: 'Acquisition and development of cryptographic products follow approved procedures.'
    descFi: 'Salaustuotteiden hankinta ja kehittäminen noudattavat hyväksyttyjä menettelyjä.'
    policyRule: manualRule
  }

  // ── 5.10 Communication Security ────────────────────────────────────────────
  {
    id: 'CS-01', group: 'CS', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Technical safeguards', nameFi: 'Tekniset suojakeinot'
    descEn: 'Subnets carrying service data are associated with a network security group.'
    descFi: 'Palvelun tietoa välittävät aliverkot on liitetty verkon suojausryhmään.'
    policyRule: subnetWithoutNsgRule
  }
  {
    id: 'CS-02', group: 'CS', bucket: 'A', effect: 'Audit', recommended: ''
    nameEn: 'Security Requirements to Connect within the SP Network', nameFi: 'Turvallisuusvaatimukset palveluntarjoajan verkkoon liittymiselle'
    descEn: 'Inbound network security group rules do not allow unrestricted access from the Internet.'
    descFi: 'Saapuvat verkon suojausryhmän säännöt eivät salli rajoittamatonta pääsyä internetistä.'
    policyRule: nsgOpenInboundRule
  }
  {
    id: 'CS-03', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'Network monitoring and intrusion detection evidence'
    nameEn: 'Monitoring of Connections within the SP Network', nameFi: 'Yhteyksien valvonta palveluntarjoajan verkossa'
    descEn: 'Connections within the SP network are monitored for security events.'
    descFi: 'Palveluntarjoajan verkon yhteyksiä valvotaan turvallisuustapahtumien havaitsemiseksi.'
    policyRule: manualRule
  }
  {
    id: 'CS-04', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'Dedicated administration network architecture documentation'
    nameEn: 'Networks for Administration', nameFi: 'Hallintaverkot'
    descEn: 'Administration networks are separated and protected.'
    descFi: 'Hallintaverkot on eriytetty ja suojattu.'
    policyRule: manualRule
  }
  {
    id: 'CS-05', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'Network segmentation and VLAN separation documentation'
    nameEn: 'Traffic Separation in Shared Network Environments', nameFi: 'Liikenteen erottelu jaetuissa verkkoympäristöissä'
    descEn: 'Network traffic of different tenants is separated in shared environments.'
    descFi: 'Eri asiakkaiden verkkoliikenne eriytetään jaetuissa ympäristöissä.'
    policyRule: manualRule
  }
  {
    id: 'CS-06', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'Network topology documentation and review records'
    nameEn: 'Network Topology Documentation', nameFi: 'Verkkotopologian dokumentointi'
    descEn: 'Network topology is documented and kept up to date.'
    descFi: 'Verkkotopologia on dokumentoitu ja pidetään ajan tasalla.'
    policyRule: manualRule
  }
  {
    id: 'CS-07', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'SDN security configuration and monitoring evidence'
    nameEn: 'Software-Defined Networking', nameFi: 'Ohjelmistomääritelty verkko'
    descEn: 'Software-defined networking is secured and monitored.'
    descFi: 'Ohjelmistomääritelty verkko on suojattu ja sitä valvotaan.'
    policyRule: manualRule
  }
  {
    id: 'CS-08', group: 'CS', bucket: 'B', effect: 'Manual', recommended: 'Data transmission classification and protection policies'
    nameEn: 'Data Transmission Policies', nameFi: 'Tiedonsiirtopolitiikat'
    descEn: 'Policies for data transmission are defined based on classification levels.'
    descFi: 'Tiedonsiirtopolitiikat on määritelty luokittelutasojen perusteella.'
    policyRule: manualRule
  }

  // ── 5.11 Portability and Interoperability ──────────────────────────────────
  {
    id: 'PI-01', group: 'PI', bucket: 'B', effect: 'Manual', recommended: 'API documentation and secure interface design evidence'
    nameEn: 'Input and Output Interfaces', nameFi: 'Syöte- ja tulosteliitännät'
    descEn: 'Inbound and outbound interfaces are protected and documented for secure access.'
    descFi: 'Syöte- ja tulosteliitännät on suojattu ja dokumentoitu turvallista käyttöä varten.'
    policyRule: manualRule
  }
  {
    id: 'PI-02', group: 'PI', bucket: 'B', effect: 'Manual', recommended: 'Data portability and contractual agreement documentation'
    nameEn: 'Contractual Agreements for the Provision of Data', nameFi: 'Sopimukselliset järjestelyt tiedon toimittamiseen'
    descEn: 'Contractual agreements ensure the SC can retrieve data in standard formats.'
    descFi: 'Sopimusjärjestelyt varmistavat, että asiakas voi noutaa tietonsa vakiomuodoissa.'
    policyRule: manualRule
  }
  {
    id: 'PI-03', group: 'PI', bucket: 'B', effect: 'Manual', recommended: 'Secure deletion procedure and verification records'
    nameEn: 'Secure Deletion of Data', nameFi: 'Tiedon turvallinen poistaminen'
    descEn: 'Data is securely deleted when requested or when the service is terminated.'
    descFi: 'Tieto poistetaan turvallisesti pyydettäessä tai palvelun päättyessä.'
    policyRule: manualRule
  }

  // ── 5.12 Change and Configuration Management ───────────────────────────────
  {
    id: 'CCM-01', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Change management policy documentation'
    nameEn: 'Policies and Categorisation for Changes to ICT systems', nameFi: 'ICT-järjestelmien muutosten politiikat ja luokittelu'
    descEn: 'Policies and procedures for secure change management are defined and implemented.'
    descFi: 'Turvallisen muutostenhallinnan politiikat ja menettelyt on määritelty ja toteutettu.'
    policyRule: manualRule
  }
  {
    id: 'CCM-02', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Change testing and approval process documentation'
    nameEn: 'Testing, Approval and notification of Changes', nameFi: 'Muutosten testaus, hyväksyntä ja ilmoittaminen'
    descEn: 'Changes are tested, approved and notified before implementation.'
    descFi: 'Muutokset testataan, hyväksytään ja niistä ilmoitetaan ennen käyttöönottoa.'
    policyRule: manualRule
  }
  {
    id: 'CCM-03', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Change logging and version control evidence'
    nameEn: 'Performing, Logging and Version Control of Changes', nameFi: 'Muutosten suorittaminen, kirjaaminen ja versionhallinta'
    descEn: 'Changes are logged and version controlled.'
    descFi: 'Muutokset kirjataan ja versioidaan.'
    policyRule: manualRule
  }
  {
    id: 'CCM-04', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Configuration management database and baseline evidence'
    nameEn: 'Configuration Management', nameFi: 'Konfiguraationhallinta'
    descEn: 'Configuration items are managed and baselines are maintained.'
    descFi: 'Konfiguraatiokohteita hallitaan ja perustasot ylläpidetään.'
    policyRule: manualRule
  }
  {
    id: 'CCM-05', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Configuration review and drift detection evidence'
    nameEn: 'Configuration Review', nameFi: 'Konfiguraation katselmointi'
    descEn: 'Configurations are reviewed and deviations are detected and corrected.'
    descFi: 'Konfiguraatiot katselmoidaan ja poikkeamat havaitaan ja korjataan.'
    policyRule: manualRule
  }
  {
    id: 'CCM-06', group: 'CCM', bucket: 'B', effect: 'Manual', recommended: 'Patch management process and timeline evidence'
    nameEn: 'Patch Management', nameFi: 'Päivitystenhallinta'
    descEn: 'Patches are applied in a timely and controlled manner.'
    descFi: 'Päivitykset asennetaan oikea-aikaisesti ja hallitusti.'
    policyRule: manualRule
  }

  // ── 5.13 Development of Information Systems ────────────────────────────────
  {
    id: 'DEV-01', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Secure development lifecycle policy documentation'
    nameEn: 'Policies for the Development and Procurement of Information Systems', nameFi: 'Tietojärjestelmien kehittämisen ja hankinnan politiikat'
    descEn: 'Policies, procedures and documentation are in place for secure development of services and infrastructure.'
    descFi: 'Politiikat, menettelyt ja dokumentaatio ovat käytössä palveluiden ja infrastruktuurin turvalliseen kehittämiseen.'
    policyRule: manualRule
  }
  {
    id: 'DEV-02', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Supply chain security assessment records'
    nameEn: 'Development Supply Chain Security', nameFi: 'Kehityksen toimitusketjun turvallisuus'
    descEn: 'Supply chain security is assessed and managed for development activities.'
    descFi: 'Toimitusketjun turvallisuus arvioidaan ja hallitaan kehitystoiminnassa.'
    policyRule: manualRule
  }
  {
    id: 'DEV-03', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Development environment security controls documentation'
    nameEn: 'Secure Development Environment', nameFi: 'Turvallinen kehitysympäristö'
    descEn: 'Development environments are secured and separated from production.'
    descFi: 'Kehitysympäristöt on suojattu ja eriytetty tuotannosta.'
    policyRule: manualRule
  }
  {
    id: 'DEV-04', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Environment separation architecture documentation'
    nameEn: 'Separation of Environments', nameFi: 'Ympäristöjen eriyttäminen'
    descEn: 'Development, testing and production environments are separated.'
    descFi: 'Kehitys-, testi- ja tuotantoympäristöt on eriytetty.'
    policyRule: manualRule
  }
  {
    id: 'DEV-05', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Security feature design and implementation documentation'
    nameEn: 'Development of Security Features', nameFi: 'Turvallisuusominaisuuksien kehittäminen'
    descEn: 'Security features are designed and developed as an integral part of the service.'
    descFi: 'Turvallisuusominaisuudet suunnitellaan ja kehitetään palvelun kiinteänä osana.'
    policyRule: manualRule
  }
  {
    id: 'DEV-06', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Security testing and vulnerability identification records'
    nameEn: 'Identification of Vulnerabilities of the Service', nameFi: 'Palvelun haavoittuvuuksien tunnistaminen'
    descEn: 'Vulnerabilities in the service are identified through security testing.'
    descFi: 'Palvelun haavoittuvuudet tunnistetaan tietoturvatestauksella.'
    policyRule: manualRule
  }
  {
    id: 'DEV-07', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Outsourced development security requirements documentation'
    nameEn: 'Outsourcing of the Development', nameFi: 'Kehityksen ulkoistaminen'
    descEn: 'Outsourced development meets the same security requirements as internal development.'
    descFi: 'Ulkoistettu kehitys täyttää samat turvallisuusvaatimukset kuin sisäinen kehitys.'
    policyRule: manualRule
  }
  {
    id: 'DEV-08', group: 'DEV', bucket: 'B', effect: 'Manual', recommended: 'Component supplier security assessment records'
    nameEn: 'Controlling exchanges with suppliers of functional components', nameFi: 'Toiminnallisten komponenttien toimittajien vaihtojen hallinta'
    descEn: 'Exchanges with suppliers of functional components are controlled and secured.'
    descFi: 'Toiminnallisten komponenttien toimittajien kanssa tapahtuvat vaihdot hallitaan ja suojataan.'
    policyRule: manualRule
  }

  // ── 5.14 Procurement Management ────────────────────────────────────────────
  {
    id: 'PM-01', group: 'PM', bucket: 'B', effect: 'Manual', recommended: 'Third party risk assessment and monitoring documentation'
    nameEn: 'Policies and Procedures for Controlling and Monitoring Third Parties', nameFi: 'Kolmansien osapuolten valvonnan politiikat ja menettelyt'
    descEn: 'Policies and procedures ensure sufficient security in third party activities contributing to the service.'
    descFi: 'Politiikat ja menettelyt varmistavat riittävän turvallisuuden palveluun osallistuvien kolmansien osapuolten toiminnassa.'
    policyRule: manualRule
  }
  {
    id: 'PM-02', group: 'PM', bucket: 'B', effect: 'Manual', recommended: 'Supplier directory and exit strategy documentation'
    nameEn: 'Directory of Suppliers and Exit Strategies', nameFi: 'Toimittajarekisteri ja irtautumisstrategiat'
    descEn: 'A directory of suppliers is maintained and exit strategies are defined.'
    descFi: 'Toimittajarekisteriä ylläpidetään ja irtautumisstrategiat on määritelty.'
    policyRule: manualRule
  }

  // ── 5.15 Incident Management ───────────────────────────────────────────────
  {
    id: 'IM-01', group: 'IM', bucket: 'B', effect: 'Manual', recommended: 'Microsoft Sentinel incident response and automation'
    nameEn: 'Policy for Information Security Incident Management', nameFi: 'Tietoturvapoikkeamien hallinnan politiikka'
    descEn: 'Policies and procedures are defined and implemented to ensure fast, efficient and orderly response to incidents.'
    descFi: 'Politiikat ja menettelyt on määritelty ja toteutettu nopean, tehokkaan ja hallitun poikkeamiin reagoinnin varmistamiseksi.'
    policyRule: manualRule
  }
  {
    id: 'IM-02', group: 'IM', bucket: 'B', effect: 'Manual', recommended: 'Incident handling workflow and evidence preservation records'
    nameEn: 'Handling of Information Security Incidents', nameFi: 'Tietoturvapoikkeamien käsittely'
    descEn: 'Incidents are handled through a defined process including containment, investigation and recovery.'
    descFi: 'Poikkeamat käsitellään määritellyn prosessin kautta sisältäen rajauksen, tutkimisen ja palautumisen.'
    policyRule: manualRule
  }
  {
    id: 'IM-03', group: 'IM', bucket: 'B', effect: 'Manual', recommended: 'Authority reporting procedure and SC notification documentation'
    nameEn: 'Involvement of SCs and relevant authorities when incidents occur', nameFi: 'Asiakkaiden ja viranomaisten osallistaminen poikkeamatilanteissa'
    descEn: 'SCs and relevant authorities are involved and notified when security incidents occur.'
    descFi: 'Asiakkaat ja asianomaiset viranomaiset osallistetaan ja heille ilmoitetaan turvallisuuspoikkeamista.'
    policyRule: manualRule
  }

  // ── 5.16 Business Continuity ───────────────────────────────────────────────
  {
    id: 'BC-01', group: 'BC', bucket: 'B', effect: 'Manual', recommended: 'Business continuity management framework documentation'
    nameEn: 'Business Continuity Policies and Management Responsibility', nameFi: 'Jatkuvuushallinnan politiikat ja johdon vastuu'
    descEn: 'Policies and procedures ensure efficient business continuity management for the service.'
    descFi: 'Politiikat ja menettelyt varmistavat tehokkaan jatkuvuushallinnan palvelulle.'
    policyRule: manualRule
  }
  {
    id: 'BC-02', group: 'BC', bucket: 'B', effect: 'Manual', recommended: 'Business impact analysis documentation'
    nameEn: 'Business Impact Analysis', nameFi: 'Liiketoimintavaikutusten analyysi'
    descEn: 'Business impact analysis is performed and maintained for the service.'
    descFi: 'Liiketoimintavaikutusten analyysi suoritetaan ja ylläpidetään palvelulle.'
    policyRule: manualRule
  }
  {
    id: 'BC-03', group: 'BC', bucket: 'B', effect: 'Manual', recommended: 'Business continuity plan documentation'
    nameEn: 'Business Continuity Plan', nameFi: 'Jatkuvuussuunnitelma'
    descEn: 'A business continuity plan is defined, documented and maintained.'
    descFi: 'Jatkuvuussuunnitelma on määritelty, dokumentoitu ja sitä ylläpidetään.'
    policyRule: manualRule
  }
  {
    id: 'BC-04', group: 'BC', bucket: 'B', effect: 'Manual', recommended: 'Business continuity testing and exercise records'
    nameEn: 'Business Continuity Tests and Exercises', nameFi: 'Jatkuvuushallinnan testit ja harjoitukset'
    descEn: 'Business continuity plans are tested and exercised regularly.'
    descFi: 'Jatkuvuussuunnitelmia testataan ja harjoitellaan säännöllisesti.'
    policyRule: manualRule
  }

  // ── 5.17 Compliance ────────────────────────────────────────────────────────
  {
    id: 'CO-01', group: 'CO', bucket: 'B', effect: 'Manual', recommended: 'Compliance requirement tracking and review evidence'
    nameEn: 'Policies for ensuring compliance', nameFi: 'Vaatimustenmukaisuuden varmistamisen politiikat'
    descEn: 'Policies and procedures ensure compliance with legal, regulatory and contractual requirements.'
    descFi: 'Politiikat ja menettelyt varmistavat lain, säädösten ja sopimusten vaatimusten noudattamisen.'
    policyRule: manualRule
  }
  {
    id: 'CO-02', group: 'CO', bucket: 'B', effect: 'Manual', recommended: 'Audit planning, execution and report documentation'
    nameEn: 'Planning and Conducting Audits', nameFi: 'Auditointien suunnittelu ja toteuttaminen'
    descEn: 'Audits are planned, conducted and reported to verify compliance.'
    descFi: 'Auditoinnit suunnitellaan, toteutetaan ja raportoidaan vaatimustenmukaisuuden todentamiseksi.'
    policyRule: manualRule
  }
  {
    id: 'CO-03', group: 'CO', bucket: 'B', effect: 'Manual', recommended: 'National accreditation and certification records'
    nameEn: 'National accreditation of the service', nameFi: 'Palvelun kansallinen akkreditointi'
    descEn: 'The service has the required national accreditations or certifications.'
    descFi: 'Palvelulla on vaaditut kansalliset akkreditoinnit tai sertifioinnit.'
    policyRule: manualRule
  }

  // ── 5.18 User Documentation and Location Related Risks ─────────────────────
  {
    id: 'UDL-01', group: 'UDL', bucket: 'B', effect: 'Manual', recommended: 'SC security guidelines and documentation'
    nameEn: 'Guidelines and Recommendations for SCs', nameFi: 'Ohjeet ja suositukset asiakkaille'
    descEn: 'SC is provided with sufficient information to enable secure configuration and use of the service.'
    descFi: 'Asiakkaalle tarjotaan riittävät tiedot palvelun turvalliseen konfigurointiin ja käyttöön.'
    policyRule: manualRule
  }
  {
    id: 'UDL-02', group: 'UDL', bucket: 'B', effect: 'Manual', recommended: 'Data residency and location risk assessment documentation'
    nameEn: 'Risks Related to Locations of Data Processing and Storage', nameFi: 'Tiedon käsittely- ja tallennuspaikkoihin liittyvät riskit'
    descEn: 'Risks related to the locations where data is processed and stored are identified and managed.'
    descFi: 'Tiedon käsittely- ja tallennuspaikkoihin liittyvät riskit tunnistetaan ja hallitaan.'
    policyRule: manualRule
  }
  {
    id: 'UDL-03', group: 'UDL', bucket: 'B', effect: 'Manual', recommended: 'Government investigation request handling procedure documentation'
    nameEn: 'Dealing with Investigation Requests from Government Agencies', nameFi: 'Viranomaisten tietopyyntöjen käsittely'
    descEn: 'Procedures are defined for dealing with investigation requests from government agencies.'
    descFi: 'Menettelyt viranomaisten tietopyyntöjen käsittelyyn on määritelty.'
    policyRule: manualRule
  }

  // ── 5.19 Product Security ──────────────────────────────────────────────────
  {
    id: 'PSS-01', group: 'PSS', bucket: 'B', effect: 'Manual', recommended: 'Error handling and logging mechanism documentation'
    nameEn: 'Error Handling and Logging Mechanisms', nameFi: 'Virheenkäsittely- ja lokitusmekanismit'
    descEn: 'SCs have access to sufficient information through error handling, logging and reporting mechanisms.'
    descFi: 'Asiakkaille tarjotaan riittävät tiedot virheenkäsittely-, lokitus- ja raportointimekanismien kautta.'
    policyRule: manualRule
  }
  {
    id: 'PSS-02', group: 'PSS', bucket: 'B', effect: 'Manual', recommended: 'Session management security controls documentation'
    nameEn: 'Session Management', nameFi: 'Istunnonhallinta'
    descEn: 'Session management is implemented securely with appropriate timeouts and controls.'
    descFi: 'Istunnonhallinta on toteutettu turvallisesti asianmukaisin aikakatkaisuin ja hallintamenetelmin.'
    policyRule: manualRule
  }
  {
    id: 'PSS-03', group: 'PSS', bucket: 'B', effect: 'Manual', recommended: 'VM and container image hardening and scanning evidence'
    nameEn: 'Images for Virtual Machines and Containers', nameFi: 'Virtuaalikoneiden ja konttien levykuvat'
    descEn: 'Images for virtual machines and containers are hardened and verified.'
    descFi: 'Virtuaalikoneiden ja konttien levykuvat kovennetaan ja todennetaan.'
    policyRule: manualRule
  }
  {
    id: 'PSS-04', group: 'PSS', bucket: 'B', effect: 'Manual', recommended: 'National SES evaluation and approval records'
    nameEn: 'National evaluation and approval of SES', nameFi: 'SES:n kansallinen arviointi ja hyväksyntä'
    descEn: 'Security Enforcement Systems are evaluated and approved nationally when required.'
    descFi: 'Turvallisuuden toteutusjärjestelmät arvioidaan ja hyväksytään kansallisesti tarvittaessa.'
    policyRule: manualRule
  }

  // ── 5.20 Endpoint Management ───────────────────────────────────────────────
  {
    id: 'EM-01', group: 'EM', bucket: 'B', effect: 'Manual', recommended: 'Endpoint management policy documentation'
    nameEn: 'Endpoint management policies', nameFi: 'Päätelaitehallinnan politiikat'
    descEn: 'Policies and procedures ensure sufficient protection for all endpoints permitted to access the service.'
    descFi: 'Politiikat ja menettelyt varmistavat riittävän suojauksen kaikille palveluun pääsyn salliville päätelaitteille.'
    policyRule: manualRule
  }
  {
    id: 'EM-02', group: 'EM', bucket: 'B', effect: 'Manual', recommended: 'Hardware and media protection controls documentation'
    nameEn: 'Protection of hardware and media', nameFi: 'Laitteiston ja median suojaus'
    descEn: 'Hardware and media are protected against unauthorized access and tampering.'
    descFi: 'Laitteisto ja media suojataan luvattomalta pääsyltä ja peukaloinnilta.'
    policyRule: manualRule
  }
  {
    id: 'EM-03', group: 'EM', bucket: 'B', effect: 'Manual', recommended: 'Endpoint software and data protection controls documentation'
    nameEn: 'Protection of software and data', nameFi: 'Ohjelmistojen ja tietojen suojaus'
    descEn: 'Software and data on endpoints are protected with appropriate controls.'
    descFi: 'Päätelaitteiden ohjelmistot ja tiedot suojataan asianmukaisin hallintakeinoin.'
    policyRule: manualRule
  }
  {
    id: 'EM-04', group: 'EM', bucket: 'B', effect: 'Manual', recommended: 'Endpoint connectivity and network protection controls documentation'
    nameEn: 'Protection of endpoint connections and connectivity', nameFi: 'Päätelaitteiden yhteyksien suojaus'
    descEn: 'Endpoint connections and connectivity are protected and controlled.'
    descFi: 'Päätelaitteiden yhteydet suojataan ja hallitaan.'
    policyRule: manualRule
  }
  {
    id: 'EM-05', group: 'EM', bucket: 'B', effect: 'Manual', recommended: 'Privileged access workstation and administrator separation evidence'
    nameEn: 'Separation of administrator tasks', nameFi: 'Ylläpitotehtävien eriyttäminen'
    descEn: 'Administrator tasks are separated and performed from dedicated secure endpoints.'
    descFi: 'Ylläpitotehtävät eriytetään ja suoritetaan erillisiltä suojatuilta päätelaitteilta.'
    policyRule: manualRule
  }
]

resource policyDefinitions 'Microsoft.Authorization/policyDefinitions@2025-01-01' = [
  for c in controls: {
    name: 'kripa-${toLower(replace(c.id, '-', ''))}'
    properties: {
      policyType: 'Custom'
      mode: 'All'
      displayName: '${c.id} ${c.nameEn} / ${c.nameFi}'
      description: '${c.descEn} ${c.descFi}'
      metadata: {
        category: 'KriPa pilvipalvelukriteerit'
        frameworkControl: c.id
        subdivision: c.group
        bucket: c.bucket
        recommendedExtension: empty(c.recommended) ? 'Evaluates live' : c.recommended
        version: '0.1.0'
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
  name: 'kripa-draft'
  properties: {
    policyType: 'Custom'
    displayName: 'KriPa pilvipalvelukriteerit (luonnos) / KriPa cloud service criteria (draft)'
    description: 'Kansallisen kriteeristöpankin (KriPa) pilvipalvelukriteerit, luonnos 18.12.2025. Azure Policylla seurattavat vaatimukset (buckets A and B). Fyysiset, henkilöstö- ja organisatoriset vaatimukset seurataan vakuutusmatriisissa. National criteria bank (KriPa) cloud service criteria, draft 18.12.2025. Policy relevant controls (buckets A and B). Physical, personnel and organisational controls are tracked in the attestation matrix.'
    metadata: {
      category: 'KriPa pilvipalvelukriteerit'
      classificationLevel: classificationLevel
      version: '0.1.0'
    }
    policyDefinitionGroups: [
      {
        name: 'OIS'
        displayName: 'Organisation of Information Security / Tietoturvallisuuden organisointi'
      }
      {
        name: 'ISP'
        displayName: 'Information Security Policies / Tietoturvapolitiikat'
      }
      {
        name: 'RM'
        displayName: 'Risk Management / Riskienhallinta'
      }
      {
        name: 'HR'
        displayName: 'Human Resources / Henkilöstöturvallisuus'
      }
      {
        name: 'AM'
        displayName: 'Asset Management / Omaisuudenhallinta'
      }
      {
        name: 'PS'
        displayName: 'Physical Security / Fyysinen turvallisuus'
      }
      {
        name: 'OPS'
        displayName: 'Operational Security / Käytön turvallisuus'
      }
      {
        name: 'IAM'
        displayName: 'Identity, Authentication and Access Control / Identiteetin, todennuksen ja pääsynhallinta'
      }
      {
        name: 'CKM'
        displayName: 'Cryptography and Key Management / Salaus ja avaintenhallinta'
      }
      {
        name: 'CS'
        displayName: 'Communication Security / Tietoliikenneturvallisuus'
      }
      {
        name: 'PI'
        displayName: 'Portability and Interoperability / Siirrettävyys ja yhteentoimivuus'
      }
      {
        name: 'CCM'
        displayName: 'Change and Configuration Management / Muutos- ja konfiguraationhallinta'
      }
      {
        name: 'DEV'
        displayName: 'Development of Information Systems / Tietojärjestelmien kehittäminen'
      }
      {
        name: 'PM'
        displayName: 'Procurement Management / Hankintojenhallinta'
      }
      {
        name: 'IM'
        displayName: 'Incident Management / Poikkeamanhallinta'
      }
      {
        name: 'BC'
        displayName: 'Business Continuity / Jatkuvuudenhallinta'
      }
      {
        name: 'CO'
        displayName: 'Compliance / Vaatimustenmukaisuus'
      }
      {
        name: 'UDL'
        displayName: 'User Documentation and Location Related Risks / Käyttäjädokumentaatio ja sijaintiin liittyvät riskit'
      }
      {
        name: 'PSS'
        displayName: 'Product Security / Tuoteturvallisuus'
      }
      {
        name: 'EM'
        displayName: 'Endpoint Management / Päätelaitehallinta'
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

@description('Resource id of the KriPa pilvipalvelukriteerit policy initiative.')
output initiativeId string = initiative.id

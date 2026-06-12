# Deployment and operations guide / Käyttöönotto- ja ylläpito-ohje

This guide explains how a public administration organization deploys and operates
the Katakri 2020 and PiTuKri v1.1 policy initiatives. It is written in English and
Finnish.

Tämä ohje kuvaa, kuinka julkishallinnon organisaatio ottaa käyttöön ja ylläpitää
Katakri 2020- ja PiTuKri v1.1 -aloitteet. Ohje on kirjoitettu englanniksi ja suomeksi.

## 1. What is deployed / Mitä otetaan käyttöön

EN. Two custom policy initiatives (policy set definitions) and one assignment each:
- Katakri 2020 information assurance, 24 policy definitions grouped by subdivision T and I.
- PiTuKri v1.1 cloud service information security, 22 policy definitions grouped by
  subdivisions TJ, TT, IP, JT, SA, KT, SI, and MH.
Controls that cannot be governed by Azure Policy are tracked in the attestation
matrices under the attestation folder.

FI. Kaksi mukautettua aloitetta (policy set -määritystä) ja kummallekin yksi kohdennus:
- Katakri 2020 tekninen tietoturvallisuus, 24 Azure Policy -määritystä ryhmiteltynä
  osa-alueisiin T ja I.
- PiTuKri v1.1 pilvipalveluiden tietoturvallisuus, 22 Azure Policy -määritystä ryhmiteltynä
  osa-alueisiin TJ, TT, IP, JT, SA, KT, SI ja MH.
Vaatimukset, joita ei voida valvoa Azure Policyn avulla, seurataan attestation-kansion
vakuutusmatriiseissa.

## 2. Prerequisites / Edellytykset

EN.
- Azure CLI with the Bicep tooling, or Azure PowerShell.
- Permission to create policy definitions and assignments at the target scope. The
  built in role Resource Policy Contributor at the subscription, plus the ability to
  create role assignments if you later add remediation, is sufficient. Owner also works.
- The deployment is at subscription scope. For management group scope, change the
  target scope and deploy with the management group parameter.

FI.
- Azure CLI ja Bicep-työkalut, tai Azure PowerShell.
- Oikeus luoda Azure Policy -määrityksiä ja kohdennuksia kohdealueelle. Sisäänrakennettu
  rooli Resource Policy Contributor tilauksen tasolla riittää, ja korjaustoimien
  lisäämiseen tarvitaan lisäksi oikeus luoda roolimäärityksiä. Myös Owner kelpaa.
- Käyttöönotto tapahtuu tilauksen tasolla. Hallintaryhmän tasolle vaihda kohdealue ja
  ota käyttöön hallintaryhmän parametrilla.

## 3. Deploy / Käyttöönotto

EN. Review and edit main.bicepparam first. Set the classification level and the region.

FI. Tarkista ja muokkaa ensin main.bicepparam. Aseta luokitustaso ja alue.

```pwsh
az login
az account set --subscription "<subscription id>"

az deployment sub create `
  --name finnish-policy `
  --location swedencentral `
  --template-file main.bicep `
  --parameters main.bicepparam
```

EN. Azure PowerShell alternative:

FI. Vaihtoehto Azure PowerShellilla:

```pwsh
New-AzSubscriptionDeployment `
  -Name finnish-policy `
  -Location swedencentral `
  -TemplateFile main.bicep `
  -TemplateParameterFile main.bicepparam
```

## 4. Classification levels / Luokitustasot

| Parameter value | English | Suomeksi |
|---|---|---|
| TL IV | RESTRICTED | Käyttö rajoitettu |
| TL III | CONFIDENTIAL | Luottamuksellinen |
| TL II | SECRET | Salainen |

EN. The classification level is recorded on the initiatives and assignments. In this
version it is descriptive metadata. Effect tightening per level is performed in step 7.

FI. Luokitustaso kirjataan aloitteisiin ja kohdennuksiin. Tässä versiossa se on
kuvaileva metatieto. Vaikutusten tiukennus tasokohtaisesti tehdään kohdassa 7.

## 5. How compliance appears / Miten vaatimustenmukaisuus näkyy

EN. Open Azure Policy in the portal, then Compliance. Select an assignment to see
compliance grouped by subdivision. Controls evaluate as follows:
- Audit and AuditIfNotExists controls report Compliant or Non compliant automatically.
- Manual controls start as Unknown and are set by an attestation (step 6).

FI. Avaa portaalissa Azure Policy ja sitten Compliance. Valitse kohdennus, jolloin
näet vaatimustenmukaisuuden osa-alueittain. Vaatimukset arvioidaan näin:
- Audit- ja AuditIfNotExists-vaatimukset raportoivat tilan automaattisesti.
- Manual-vaatimukset ovat aluksi Unknown ja asetetaan attestoinnilla (kohta 6).

## 6. Manual controls and attestation / Manual-vaatimukset ja attestointi

EN. Controls with the Manual effect are governance, identity, or in guest items that
Azure cannot fully observe. Record their state in two complementary ways:
- In Azure Policy, set a Microsoft.PolicyInsights attestation on the Manual control
  with the compliance state and supporting evidence link.
- In the attestation matrices (attestation folder), fill the Owner, Last attested,
  and Status columns. These matrices also cover the physical and personnel controls
  that are not in the initiative at all.

FI. Manual-vaikutuksella merkityt vaatimukset ovat hallinnollisia, identiteettiin
liittyviä tai järjestelmän sisäisiä kohteita, joita Azure ei voi täysin havaita.
Kirjaa niiden tila kahdella toisiaan täydentävällä tavalla:
- Aseta Azure Policyssä Microsoft.PolicyInsights-attestointi Manual-vaatimukselle
  vaatimustenmukaisuuden tilalla ja todistuslinkillä.
- Täytä vakuutusmatriiseissa (attestation-kansio) sarakkeet Owner, Last attested ja
  Status. Nämä matriisit kattavat myös fyysiset ja henkilöstöön liittyvät vaatimukset,
  jotka eivät ole lainkaan aloitteessa.

## 7. Tightening to enforcement / Tiukennus estavaksi

EN. Every policy definition exposes an effect parameter with allowed values Audit,
AuditIfNotExists, Deny, Manual, and Disabled. To enforce a control, set its effect to
Deny in the assignment parameters for the higher classification levels. Start with the
live evaluating controls (network exposure, storage TLS, storage encryption) because
their conditions are precise. Validate impact with a what if deployment before enforcing.

FI. Jokaisella Azure Policy -määrityksellä on effect-parametri sallituilla arvoilla Audit,
AuditIfNotExists, Deny, Manual ja Disabled. Estääksesi vaatimuksen aseta sen effect
arvoon Deny kohdennuksen parametreissa korkeammilla luokitustasoilla. Aloita live-
arvioivista vaatimuksista (verkon altistus, tallennustilan TLS, tallennustilan salaus),
koska niiden ehdot ovat tarkkoja. Varmista vaikutus what if -ajolla ennen estämistä.

## 8. Extending coverage / Kattavuuden laajentaminen

EN. Controls in bucket B name a recommended Azure built in policy or mechanism in their
metadata field recommendedExtension. To raise live coverage, add the named built in
policies as additional members of the initiative, then move the corresponding control
from Manual toward Audit. Keep the control identifier in the policy metadata so
traceability to the framework is preserved.

FI. B-luokan vaatimukset nimeävät suositellun Azure-sisäänrakennetun Azure Policy
-määrityksen tai mekanismin metatietokentässä recommendedExtension. Nostaaksesi live-kattavuutta lisää
nimetyt sisäänrakennetut Azure Policy -määritykset aloitteen jäseniksi ja siirrä vastaava vaatimus
Manual-tilasta kohti Audit-tilaa. Säilytä vaatimustunnus Azure Policy -määrityksen metatiedoissa,
jotta jäljitettävyys kriteeristöön säilyy.

## 9. Important limitation / Tärkeä rajoitus

EN. The control titles and requirement summaries are working summaries aligned to the
public framework structure. Before relying on this for an official audit, reconcile the
exact requirement wording and the per classification level applicability against the
official Katakri 2020 and PiTuKri v1.1 source documents published by the competent
authorities.

FI. Vaatimusten otsikot ja tiivistelmät ovat työversioita, jotka noudattavat
kriteeristöjen julkista rakennetta. Ennen kuin tähän tukeudutaan virallisessa
auditoinnissa, täsmää vaatimusten tarkka sanamuoto ja luokitustasokohtainen
sovellettavuus toimivaltaisten viranomaisten julkaisemiin virallisiin Katakri 2020- ja
PiTuKri v1.1 -lähdeasiakirjoihin.

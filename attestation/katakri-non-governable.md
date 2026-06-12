# Katakri 2020, controls not governable by Azure Policy

This matrix covers Katakri 2020 controls that cannot be enforced or evidenced
through Azure Policy. These are physical, personnel, and organizational process
controls. They are tracked here as a lightweight attestation register that is
reviewed on the platform audit cadence.

Tämä matriisi kattaa ne Katakri 2020 -vaatimukset, joita ei voida valvoa Azure
Policyn avulla. Kyseessä ovat fyysiset, henkilöstöön liittyvät ja hallinnolliset
prosessivaatimukset. Niitä seurataan tässä kevyenä vakuutusrekisterinä, joka
katselmoidaan alustan auditointivälin mukaisesti.

Status values: Not assessed, Compliant, Partially compliant, Non compliant.
Tilan arvot: Ei arvioitu, Vaatimustenmukainen, Osittain vaatimustenmukainen, Ei vaatimustenmukainen.

## Security management (T)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|
| T-01 | Management commits to security and approves a security policy. | Johto sitoutuu turvallisuuteen ja hyväksyy turvallisuuspolitiikan. | IV, III, II | Approved security policy document | TBD | Annual | Not assessed |
| T-02 | Security risks are identified, assessed, and treated systematically. | Turvallisuusriskit tunnistetaan, arvioidaan ja käsitellään järjestelmällisesti. | IV, III, II | Risk assessment records | TBD | Annual | Not assessed |
| T-03 | Security roles and responsibilities are defined and assigned. | Turvallisuusroolit ja vastuut on määritelty ja osoitettu. | IV, III, II | Role descriptions and RACI | TBD | Annual | Not assessed |
| T-04 | Security requirements are included in agreements and contracts. | Turvallisuusvaatimukset sisällytetään sopimuksiin. | IV, III, II | Contract security clauses | TBD | Per contract | Not assessed |
| T-05 | Security documentation and instructions are maintained and current. | Turvallisuusdokumentaatio ja ohjeet ylläpidetään ajantasaisina. | IV, III, II | Document register | TBD | Annual | Not assessed |
| T-07 | A security incident management process is established and exercised. | Turvallisuuspoikkeamien hallintaprosessi on luotu ja harjoiteltu. | IV, III, II | Incident process and exercise records | TBD | Annual | Not assessed |
| T-08 | Continuity and contingency plans exist and are tested. | Jatkuvuus- ja varautumissuunnitelmat ovat olemassa ja testattu. | IV, III, II | Continuity plan and test records | TBD | Annual | Not assessed |
| T-09 | Personnel receive security training and awareness is maintained. | Henkilöstö saa turvallisuuskoulutusta ja tietoisuutta ylläpidetään. | IV, III, II | Training register | TBD | Annual | Not assessed |
| T-10 | Security is audited and self assessments are performed. | Turvallisuutta auditoidaan ja itsearviointeja tehdään. | IV, III, II | Audit and self assessment reports | TBD | Annual | Not assessed |
| T-11 | Personnel security and clearances meet the classification level. | Henkilöstön turvallisuus ja turvallisuusselvitykset vastaavat luokitustasoa. | IV, III, II | Clearance records | TBD | Per person | Not assessed |

## Physical security (F)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|
| F-01 | Physical security goals and security zones are defined. | Fyysisen turvallisuuden tavoitteet ja turvavyöhykkeet on määritelty. | IV, III, II | Zoning plan | TBD | Annual | Not assessed |
| F-02 | Administrative area controls are in place. | Hallinnollisen alueen kontrollit ovat käyttöönotettu. | IV, III, II | Floor plan and access log | TBD | Annual | Not assessed |
| F-03 | Secured area controls are in place. | Turva-alueen kontrollit ovat käyttöönotettu. | III, II | Floor plan and access log | TBD | Annual | Not assessed |
| F-04 | Technically secured area controls are in place. | Teknisesti suojatun turva-alueen kontrollit ovat käyttöönotettu. | II | Inspection record | TBD | Annual | Not assessed |
| F-05 | Structural protection and barriers meet the required level. | Rakenteellinen suojaus ja esteet vastaavat vaadittua tasoa. | III, II | Inspection record | TBD | Annual | Not assessed |
| F-06 | Access to security areas is controlled and logged. | Pääsy turva-alueille on valvottu ja kirjattu. | IV, III, II | Access control records | TBD | Continuous | Not assessed |
| F-07 | Intrusion detection and surveillance are deployed. | Murtoilmaisu ja valvonta on käytössä. | III, II | Alarm and camera records | TBD | Continuous | Not assessed |
| F-08 | Physical data and media are protected and handled securely. | Fyysinen tietoaineisto ja media suojataan ja käsitellään turvallisesti. | IV, III, II | Media handling records | TBD | Continuous | Not assessed |

## Notes

Controls T-06, T-12, and T-13 are tracked as attestable controls in the Azure
Policy initiative using the Manual effect, not in this matrix.

Vaatimukset T-06, T-12 ja T-13 seurataan Azure Policy -aloitteessa Manual-vaikutuksella,
eikä tässä matriisissa.

# PiTuKri v1.1, controls not governable by Azure Policy

This matrix covers PiTuKri v1.1 requirement cards that cannot be enforced or
evidenced through Azure Policy. These are prerequisites, security management,
personnel security, and physical security controls. They are tracked here as a
lightweight attestation register reviewed on the platform audit cadence.

Tämä matriisi kattaa ne PiTuKri v1.1 -vaatimuskortit, joita ei voida valvoa
Azure Policyn avulla. Kyseessä ovat edellytykset, turvallisuusjohtaminen,
henkilöstöturvallisuus ja fyysinen turvallisuus. Niitä seurataan tässä kevyenä
vakuutusrekisterinä, joka katselmoidaan alustan auditointivälin mukaisesti.

Status values: Not assessed, Compliant, Partially compliant, Non compliant.
Tilan arvot: Ei arvioitu, Vaatimustenmukainen, Osittain vaatimustenmukainen, Ei vaatimustenmukainen.

The service scope column indicates the cloud service models to which the control
applies, per PiTuKri Annex 1 (IaaS, PaaS, SaaS).

## Prerequisites (EE)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Scope | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|---|
| EE-01 | Prerequisites and risk basis for cloud use are established. | Pilvipalvelun käytön edellytykset ja riskiperusta on määritetty. | IV, III, II | IaaS, PaaS, SaaS | Risk and prerequisite assessment | TBD | Annual | Not assessed |
| EE-02 | Data is classified and applicable requirements are determined. | Tiedot on luokiteltu ja sovellettavat vaatimukset määritetty. | IV, III, II | IaaS, PaaS, SaaS | Classification decision record | TBD | Annual | Not assessed |

## Security management (TJ)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Scope | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|---|
| TJ-01 | A security management system is established. | Turvallisuuden hallintajärjestelmä on luotu. | IV, III, II | IaaS, PaaS, SaaS | Management system documentation | TBD | Annual | Not assessed |
| TJ-02 | Risks are managed systematically. | Riskejä hallitaan järjestelmällisesti. | IV, III, II | IaaS, PaaS, SaaS | Risk register | TBD | Annual | Not assessed |
| TJ-03 | Roles and responsibilities are defined. | Roolit ja vastuut on määritelty. | IV, III, II | IaaS, PaaS, SaaS | Role descriptions | TBD | Annual | Not assessed |
| TJ-05 | Suppliers and subcontractors are managed and assured. | Toimittajia ja alihankkijoita hallitaan ja varmennetaan. | IV, III, II | IaaS, PaaS, SaaS | Supplier assurance records | TBD | Per supplier | Not assessed |
| TJ-06 | Security requirements are included in agreements. | Turvallisuusvaatimukset sisällytetään sopimuksiin. | IV, III, II | IaaS, PaaS, SaaS | Contract security clauses | TBD | Per contract | Not assessed |
| TJ-07 | Security documentation is maintained. | Turvallisuusdokumentaatiota ylläpidetään. | IV, III, II | IaaS, PaaS, SaaS | Document register | TBD | Annual | Not assessed |
| TJ-08 | Compliance is verified and audits are performed. | Vaatimustenmukaisuus varmennetaan ja auditoinnit suoritetaan. | IV, III, II | IaaS, PaaS, SaaS | Audit and certification records | TBD | Annual | Not assessed |

## Personnel security (HT)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Scope | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|---|
| HT-01 | Personnel reliability and background checks are performed. | Henkilöstön luotettavuus ja taustaselvitykset toteutetaan. | IV, III, II | IaaS, PaaS, SaaS | Background check records | TBD | Per person | Not assessed |
| HT-02 | Non disclosure and confidentiality commitments are signed. | Salassapito- ja vaitiolositoumukset allekirjoitetaan. | IV, III, II | IaaS, PaaS, SaaS | Signed NDA records | TBD | Per person | Not assessed |
| HT-03 | Personnel receive security training. | Henkilöstö saa turvallisuuskoulutusta. | IV, III, II | IaaS, PaaS, SaaS | Training register | TBD | Annual | Not assessed |
| HT-04 | Joiners, movers, and leavers are handled securely. | Tulo-, siirto- ja lähtöprosessit hoidetaan turvallisesti. | IV, III, II | IaaS, PaaS, SaaS | Onboarding and offboarding records | TBD | Continuous | Not assessed |
| HT-05 | Roles requiring special trust are identified and managed. | Erityistä luottamusta vaativat tehtävät tunnistetaan ja hallitaan. | IV, III, II | IaaS, PaaS, SaaS | Role trust assessment | TBD | Annual | Not assessed |

## Physical security (FT)

| Control | Requirement (EN) | Vaatimus (FI) | TL | Scope | Evidence type | Owner | Cadence | Status |
|---|---|---|---|---|---|---|---|---|
| FT-01 | Data center physical security meets the classification level. | Konesalien fyysinen turvallisuus vastaa luokitustasoa. | IV, III, II | IaaS, PaaS, SaaS | Data center certification | TBD | Annual | Not assessed |
| FT-02 | Physical access is controlled and logged. | Fyysinen pääsy on valvottu ja kirjattu. | IV, III, II | IaaS, PaaS, SaaS | Access control records | TBD | Continuous | Not assessed |
| FT-03 | Protection against environmental threats is in place. | Suojaus ympäristöuhilta on järjestetty. | IV, III, II | IaaS, PaaS, SaaS | Environmental controls record | TBD | Annual | Not assessed |
| FT-04 | Supporting utilities and power are resilient. | Tukijärjestelmät ja sähkönsyöttö ovat vikasietoiset. | IV, III, II | IaaS, PaaS, SaaS | Power and cooling records | TBD | Annual | Not assessed |
| FT-05 | Physical media are handled securely. | Fyysistä mediaa käsitellään turvallisesti. | IV, III, II | IaaS, PaaS, SaaS | Media handling records | TBD | Continuous | Not assessed |

## Notes

All other PiTuKri controls (TT, IP, JT, SA, KT, SI, MH, and TJ-04) are tracked in
the Azure Policy initiative, using audit effects for technical controls and the
Manual effect for attestable controls.

Kaikki muut PiTuKri-vaatimukset (TT, IP, JT, SA, KT, SI, MH ja TJ-04) seurataan
Azure Policy -aloitteessa käyttäen audit-vaikutuksia teknisille vaatimuksille ja
Manual-vaikutusta vakuutettaville vaatimuksille.

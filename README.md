# FinnishPolicy

Azure Policy -aloitteet kahdelle suomalaiselle turvallisuuskriteeristölle:

- **Katakri 2020** (kansallinen turvallisuusauditointikriteeristö)
- **PiTuKri v1.1** (pilvipalveluiden tietoturvallisuuden arviointikriteeristö)
- **KriPa pilvipalvelukriteerit** (kansallisen kriteeristöpankin pilvipalvelukriteerit, luonnos)

## Mitä tämä tekee

Ottaa molemmat kriteeristöt käyttöön Azure-ympäristössäsi Azure Policy
-määrityksinä, jotka seuraavat vaatimustenmukaisuutta automaattisesti. Mitään ei estetä, vaan kaikki
alkaa seurantatilassa (audit).

## Käyttöönotto kolmessa vaiheessa

### 1. Kirjaudu ja valitse tilaus

```pwsh
az login
az account set --subscription "<tilauksen nimi tai id>"
```

### 2. Aja käyttöönotto

```pwsh
az deployment sub create `
  --name finnish-policy `
  --location swedencentral `
  --template-file main.bicep `
  --parameters main.bicepparam
```

### 3. Katso tulokset

Avaa portaalissa **Policy** ja sitten **Compliance**. Valitse **Katakri 2020**-,
**PiTuKri v1.1**- tai **KriPa pilvipalvelukriteerit** -kohdennus, niin näet
vaatimustenmukaisuuden. Ensimmäinen arviointi voi kestää noin 30 minuuttia.

## Haluatko portaalin kautta?

Avaa portaalissa **Deploy a custom template**, lataa käännetty `main.json`
(`az bicep build --file main.bicep`), aseta tilaus ja luokitustaso ja paina
**Review + create**.

## Hyvä tietää

- Vaadit oikeuden luoda Azure Policy -määrityksiä kohdealueella (rooli **Resource Policy
  Contributor** tai Owner).
- Luokitustaso (`TL IV`, `TL III`, `TL II`) asetetaan tiedostossa `main.bicepparam`.
- Osa vaatimuksista on `Manual`-tilassa, koska niitä ei voi havaita Azuresta.
  Ne kuitataan attestoimalla. Fyysiset ja henkilöstöön liittyvät vaatimukset ovat
  kansiossa `attestation/`.
- Kontrollien tekstit ovat työversioita. Täsmää ne virallisiin Katakri 2020-, PiTuKri v1.1-
  ja KriPa-lähdeasiakirjoihin ennen auditointikäyttöä.

Tarkemmat ohjeet (attestointi, estäväksi tiukennus, laajennus): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

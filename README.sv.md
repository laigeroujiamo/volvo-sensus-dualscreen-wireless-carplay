# Volvo SPA (Sensus IHU 3.2) Interoperabilitetsforskning för Trådlös Dubbelskärmsprojektion (9" Mittdisplay + 12,3" Förardisplay / DIM)

> 🌐 **Språk / Languages**: [简体中文](./README.md) | [English](./README.en.md) | [繁體中文](./README.zh-TW.md) | **Svenska** | [Deutsch](./README.de.md)
> 📄 **Technical Whitepaper**: [English](./docs/TECHNICAL_SOLUTION.en.md) | [简体中文](./docs/TECHNICAL_SOLUTION.md) · ⚖️ **Legal & Safety**: [English](./DISCLAIMER.en.md) | [简体中文](./DISCLAIMER.md)

> [!CAUTION]
> **Experimentell Forskning · Varning för Hårdvaruskador, Garantiförlust och Trafiksäkerhet**
> 1. **Risk för Hårdvaruskador ("Bricking") och Förverkad Garanti**: Att ladda inofficiell, experimentell programvara på en trådlös adapter eller bilens infotainmentsystem kan **permanent skada adaptern (enkel SquashFS-partition utan A/B-reserv), orsaka omstarter i huvudenheten eller upphäva tillverkarens garanti på fordon och tillbehör**. Allt material tillhandahålls **"I BEFINTLIGT SKICK" ("AS IS")** utan några garantier; användaren bär hela ansvaret.
> 2. **Endast vid Bänktest / Stillastående i Park (`P`) & Strikt Bussisolering**: Kompilering, uppdatering och felsökning **får endast utföras på en arbetsbänk med stabil 5V-matning eller på avlyst område med fordonet helt stillastående i läge `P`** — aldrig under körning, i trafik eller vid spänningsfall under motorstart. Projektet är strikt begränsat till **infotainmentdisplayen** och rör aldrig säkerhetskritiska chassibussar (`FlexRay`, drivlina, styrning eller bromsar). Följ alltid trafikreglerna.

> [!IMPORTANT]
> **Icke-Kommersiellt Projekt · Ingen Officiell Koppling · Ingen Firmware · Ingen Kringgående av Säkerhet**
> - **Endast Personlig, Icke-Kommersiell Forskning**: Detta arkiv dokumenterar protokollinteroperabilitet (i enlighet med EU-direktiv 2009/24/EG artikel 6) och får **inte användas för kommersiell försäljning, betalda flashningstjänster eller kommersiell modifiering**.
> - **Inofficiellt Projekt**: Projektet har **ingen koppling till, auktorisation från eller stöd av Volvo Car Corporation, Apple Inc. eller någon adaptertillverkare**. Varumärken nämns uteslutande för att sakligt beskriva teknisk kompatibilitet.
> - **Noll Firmware-Distribution & Noll Kringgående av Autentisering**: Arkivet **innehåller och distribuerar inga OEM `.vbf`-filer, minnesdumpar, stängda bibliotek eller tredjeparts `.bin`/`app.img`-avbildningar** (be inte om firmware i Issues). Koden **knäcker eller kringgår inte** MFi-hårdvaruautentisering, HomeKit-signaturer, DRM-skydd eller fordonets UDS-säkerhetsåtkomst. Läs **[`DISCLAIMER.en.md`](./DISCLAIMER.en.md)** och **[`NOTICE.en.md`](./NOTICE.en.md)** i sin helhet.

---

## 1. Bakgrund och Teknisk Översikt

På Volvo SPA-modeller utrustade med **Sensus `IHU v3.2`**, 9-tums mittdisplay (`CSD`) och 12,3-tums digital förardisplay (`DIM`) kan en **trådbunden USB-anslutning** visa både helskärm i mittdisplayen (`748×856`) och sekundär kartvy i förardisplayen (`AltScreen`, `streamType=111`) när kartvyn (`CEM #223=0x04`) och ett användarutrymmestillägg är aktiva. Med en vanlig trådlös USB-adapter (utformad för bilar med en enda skärm) aktiveras däremot normalt endast mittdisplayen.

Detta projekt analyserar generationsskillnaderna i protokollen (`AirPlay/280.x` `AES-128-CTR` mot huvudenheten respektive `AirPlay/320.x` `ChaCha20-Poly1305` över 5 GHz Wi-Fi) och presenterar en **icke-invasiv kompatibilitetsbrygga via POSIX `LD_PRELOAD` (`libaltscreen_bridge.so`, 9 PLT-symboler)**:

- **Ingen åverkan på kablage eller OS-partitioner**: Bilens `Inova APIX2`-länk lämnas helt orörd och inga modifierade OS/APP-systempartitioner flashas till `IHU v3.2`.
- **Oförändrade originalbinärer på adaptern**: `/bin/CarPlayProxy.orig` och samtliga delade bibliotek förblir 100 % bit-identiska; bryggan synkroniserar skärmbeskrivningar (`displays[0..1]`), lägger till `enabledFeatures` för `320.x`, vidarebefordrar `streamType=111` utan omkodning av H.264, isolerar fyra parallella `iAP2`-sessioner och faller automatiskt tillbaka till originalläge vid snabba krascher (`<15s × 2`).

---

## 2. Objektiv Jämförelse av USB-Adapterarkitekturer

| Adapterkategori | Gränssnitt och Systemegenskaper | USB-Rollbeteende | Stöd för Dubbelskärm på Sensus Role-Switch-Port |
| :--- | :--- | :--- | :--- |
| **A. ARMv7 Embedded Linux-Adapter + `LD_PRELOAD`-Brygga**<br>*(Referens: Allwinner `TinaLinux` `musl-armhf` + `AIC8800` 5GHz, `HW3`)* | Standardtillbehörsdeskriptorer; dynamiskt länkad `libAirPlay.so` / `libiAP2Link.so` | Svarar på `bRequest=0x51` Role Switch och växlar till **USB Host** | **✅ Experimentellt Dubbelskärmsstöd**<br>*(Kräver motsvarande mottagartillägg i huvudenheten)* |
| **B. Standard Enströms Trådlös OEM-Portadapter**<br>*(Konstruerad för fabriksbilar med en skärm)* | Standardtillbehörsdeskriptorer; enströms standardlogik | Växlar till **USB Host** efter Role Switch | **⚪ Endast Mittdisplay**<br>*(Sekundär skärm och `streamType=111` utelämnas som standard)* |
| **C. USB-Slave-Mottagare för Eftermarknads-Android**<br>*(Kräver värd-app på en Android-huvudenhet)* | Anpassat VID/PID för Android USB Host | Fast **USB Device** (stöder ej Role Switch) | **➖ Annat Målsystem**<br>*(Byggd för Android USB Host, ej Sensus WinCE)* |

---

## 3. Snabbstart för Offline-Verifiering på Arbetsbänk

```bash
# 1. Installera paketet lokalt (endast Python 3.10+ standardbibliotek, inga externa beroenden)
pip install -e .

# 2. Skrivskyddad kompatibilitetsanalys av USB-deskriptorer och 5 GHz 00:A0:40-fyrar
python -m dualscreen_bridge.usb_adapter_analyzer --lang en

# 3. Offline-byggning och 11-stegs integritetskontroll mot din egen säkerhetskopia
python -m dualscreen_bridge.squashfs_bridge_builder

# 4. Torrkörning av säkerhetskontroller före bänkuppdatering (endast stabil 5V på arbetsbänk!)
python scripts/bench_update_helper.py --ssid CarPlayBox_xxxx --bssid 8c:88:2b:xx:xx:xx --dry-run
```

För fullständig protokolldokumentation och arkitekturdetaljer, se **[`docs/TECHNICAL_SOLUTION.en.md`](./docs/TECHNICAL_SOLUTION.en.md)**.

---

## 4. Tack till Communityn, Verktygsförfattare & Likasinnade Volvoägare

> **Tack Volvo för att våra vägar korsades.** Det är en sann glädje att få möta så många likasinnade Volvoägare och entusiastutvecklare – att tillsammans, rad för rad, förfina vårt Sensus-system för att göra varje körning **roligare, säkrare och ännu bättre**.

Vi vill rikta ett särskilt tack till följande öppen källkods-verktyg och projekt som använts eller inspirerat detta arbete (se [`NOTICE.en.md`](./NOTICE.en.md) för fullständig lista):
- **[OpenIHU](https://github.com/x119/OpenIHU)** ([@x119](https://github.com/x119)) · **sasdallas/Sensus** *(repo no longer public)* ([@sasdallas](https://github.com/sasdallas)) · **[sensus-sdk](https://github.com/sls13n/sensus-sdk) / [vcm-simulator](https://github.com/sls13n/vcm-simulator)** ([@sls13n](https://github.com/sls13n))
- **[SPAppstore](https://github.com/aaayd/SPAppstore) / [SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)** ([@aaayd](https://github.com/aaayd)) · **[aoihu](https://github.com/venraij/aoihu)** ([@venraij](https://github.com/venraij)) · **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture) / [SensusProbe](https://github.com/pengee/SensusProbe)** ([@pengee](https://github.com/pengee)) · **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)** ([@elliotnash](https://github.com/elliotnash))
- **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)** ([@Lystic317](https://github.com/Lystic317) / [@Zephyre195](https://github.com/Zephyre195)) · **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** ([@nis057489](https://github.com/nis057489)) · **[Nordlys](https://github.com/mortymortmort/Nordlys)** ([@mortymortmort](https://github.com/mortymortmort))
- **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** ([@madboydwg](https://github.com/madboydwg)) · **[vbfdecode](https://github.com/consp/vbfdecode)** ([@consp](https://github.com/consp)) · **[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)** ([@gorgiaxx](https://github.com/gorgiaxx)) · **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** ([@AYastrebov](https://github.com/AYastrebov)) · **[LLVM/Clang](https://llvm.org/)** & **[squashfs-tools](https://github.com/plougher/squashfs-tools)**

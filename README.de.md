# Volvo SPA (Sensus IHU 3.2) Interoperabilitätsforschung zur Drahtlosen Dual-Screen-Projektion (9" Zentraldisplay + 12,3" Kombiinstrument / DIM)

> 🌐 **Sprachen / Languages**: [简体中文](./README.md) | [English](./README.en.md) | [繁體中文](./README.zh-TW.md) | [Svenska](./README.sv.md) | **Deutsch**
> 📄 **Technical Whitepaper**: [English](./docs/TECHNICAL_SOLUTION.en.md) | [简体中文](./docs/TECHNICAL_SOLUTION.md) · ⚖️ **Rechtliches & Sicherheit**: [English](./DISCLAIMER.en.md) | [简体中文](./DISCLAIMER.md)

> [!CAUTION]
> **Experimentelles Forschungsprojekt · Warnung vor Hardwareschäden, Garantieverlust und Risiken im Straßenverkehr**
> 1. **Gefahr von Hardwareschäden („Bricking“) & Garantieverlust**: Das Laden inoffizieller, experimenteller Software auf einen drahtlosen Adapter oder ein Infotainmentsystem kann **den Adapter dauerhaft unbrauchbar machen (einzelne SquashFS-Partition ohne A/B-Backup), Abstürze der Head-Unit verursachen oder zum Verlust der Herstellergarantie von Fahrzeug und Zubehör führen**. Bereitstellung **„WIE BESEHEN“ („AS IS“)** ohne jegliche Gewährleistung; das gesamte Risiko liegt beim Nutzer.
> 2. **Nur am Labornetzteil / im Stand (`P`) & Strikte Bus-Trennung**: Kompilierung, Flashen und Tests **dürfen ausschließlich am geregelten 5V-Labornetzteil oder auf abgesperrtem Gelände bei vollständig stehendem Fahrzeug in Parkstellung (`P`) erfolgen** — niemals während der Fahrt, im öffentlichen Straßenverkehr oder während des Motorstarts. Dieses Projekt ist physisch strikt auf die **Infotainment-Anzeigedomäne** beschränkt und greift niemals auf sicherheitskritische Fahrzeugbusse (`FlexRay`, Antrieb, Lenkung, Bremse) zu. Beachten Sie stets die Straßenverkehrsordnung.

> [!IMPORTANT]
> **Nicht-Kommerziell · Keine Herstellerverbindung · Keine Firmware · Keine Sicherheitsumgehung**
> - **Rein Private, Nicht-Kommerzielle Forschung**: Dieses Repository dient ausschließlich der wissenschaftlichen Untersuchung der Software-Interoperabilität (im Rahmen von § 69e UrhG / Art. 6 der EU-Richtlinie 2009/24/EG). **Jegliche kommerzielle Nutzung, bezahlte Flash-Dienstleistungen oder gebündelter Hardwareverkauf sind strikt untersagt.**
> - **Inoffizielles Projekt**: Keine Verbindung zu, Autorisierung durch oder Unterstützung von **Volvo Car Corporation**, **Apple Inc.** oder Herstellern drahtloser Adapter. Marken werden ausschließlich zur sachlichen Beschreibung der Systemkompatibilität genannt.
> - **Kein Firmware-Vertrieb & Keine Umgehung von Schutzmaßnahmen**: Dieses Repository **enthält und verteilt keinerlei OEM-`.vbf`-Dateien, Flash-Dumps, proprietäre Protokollbibliotheken oder `.bin`/`app.img`-Adapter-Firmware** (bitte keine Firmware-Anfragen in Issues). Es werden **keine** MFi-Hardwarezertifikate, HomeKit-Signaturen, DRM-Systeme oder UDS-Sicherheitszugänge umgangen oder gefälscht. Lesen Sie vorab **[`DISCLAIMER.en.md`](./DISCLAIMER.en.md)** und **[`NOTICE.en.md`](./NOTICE.en.md)**.

---

## 1. Problemstellung und Technischer Ansatz

Bei Volvo SPA-Fahrzeugen mit **Sensus `IHU v3.2`**, 9-Zoll-Zentraldisplay (`CSD`) und digitalem 12,3-Zoll-Kombiinstrument (`DIM`) ermöglicht eine **kabelgebundene USB-Verbindung** bei aktiviertem Kartenfenster (`CEM #223=0x04`) und einer User-Space-Empfängererweiterung sowohl die Vollbildanzeige im Zentraldisplay (`748×856`) als auch den sekundären Kartenstream im Kombiinstrument (`AltScreen`, `streamType=111`). Über handelsübliche drahtlose Einzelstrom-Adapter wird standardmäßig jedoch nur das Zentraldisplay aktiviert.

Dieses Projekt dokumentiert die Protokollgenerations-Asymmetrie zwischen der kabelgebundenen Fahrzeugseite (`AirPlay/280.x` `AES-128-CTR`) und der drahtlosen 5-GHz-WLAN-Seite (`AirPlay/320.x` `ChaCha20-Poly1305`) und implementiert eine **nicht-invasive POSIX-`LD_PRELOAD`-Kompatibilitätsbrücke (`libaltscreen_bridge.so` mit 9 PLT-Symbolen)**:

- **Kein Eingriff in Fahrzeugkabelbaum oder OS-Partitionen**: Die werkseitige `Inova APIX2`-Verbindung bleibt vollständig unberührt; es werden keine modifizierten OS/APP-Systempartitionen auf die `IHU v3.2` geflasht.
- **100 % unveränderte Originalbinärdateien auf dem Adapter**: `/bin/CarPlayProxy.orig` sowie alle Systembibliotheken bleiben Bit für Bit identisch. Die Brücke synchronisiert `displays[0..1]`, ergänzt `enabledFeatures` für `320.x`, leitet `streamType=111` ohne H.264-Neucodierung weiter, isoliert vier parallele `iAP2`-Sitzungen und schaltet bei wiederholten Schnellabstürzen (`<15s × 2`) automatisch auf das unveränderte Originalprogramm zurück.

---

## 2. Sachlicher Vergleich von USB-Adapterarchitekturen

| Adapterklasse | Schnittstellen- & Systemmerkmale | USB-Rollenverhalten | Dual-Screen-Eignung am Sensus-Role-Switch-Port |
| :--- | :--- | :--- | :--- |
| **A. ARMv7 Embedded-Linux-Adapter + `LD_PRELOAD`-Brücke**<br>*(Referenz: Allwinner `TinaLinux` `musl-armhf` + `AIC8800` 5GHz, `HW3`)* | Standard-Zubehördeskriptoren; dynamisch gelinkte `libAirPlay.so` / `libiAP2Link.so` | Reagiert auf `bRequest=0x51` Role Switch und wechselt in den **USB-Host**-Modus | **✅ Experimentelle Dual-Screen-Unterstützung**<br>*(Erfordert User-Space-Empfängererweiterung auf der Head-Unit)* |
| **B. Unmodifizierter Einzelstrom-OEM-Port-Adapter**<br>*(Konzipiert für reguläre Ein-Bildschirm-Werksradios)* | Standard-Zubehördeskriptoren; Einzelstrom-Standardweiterleitung | Wechselt nach Role Switch in den **USB-Host**-Modus | **⚪ Nur Zentraldisplay**<br>*(Zweitdisplay & `streamType=111` standardmäßig nicht aktiv)* |
| **C. USB-Slave-Empfänger für Nachrüst-Android-Radios**<br>*(Erfordert Host-APK auf einem Android-Radio)* | Herstellerspezifische VID/PID für Android-USB-Hosts | Bleibt dauerhaft **USB-Device** (kein Role Switch) | **➖ Andere Zielplattform**<br>*(Für Android-USB-Hosts gebaut, nicht für Sensus WinCE)* |

---

## 3. Offline-Prüfung am Laborarbeitsplatz (Quickstart)

```bash
# 1. Lokale Installation im Entwicklungsmodus (nur Python 3.10+ Standardbibliothek)
pip install -e .

# 2. Schreibgeschützte USB-Deskriptor- & 5-GHz-Beacon-Kompatibilitätsanalyse
python -m dualscreen_bridge.usb_adapter_analyzer --lang en

# 3. Lokaler Offline-Build & 11-stufige Integritätsprüfung gegen Ihr eigenes Original-Backup
python -m dualscreen_bridge.squashfs_bridge_builder

# 4. Offline-Sicherheitsvorprüfung (--dry-run führt keinen Netzwerk-Upload aus!)
python scripts/bench_update_helper.py --ssid CarPlayBox_xxxx --bssid 8c:88:2b:xx:xx:xx --dry-run
```

Alle Protokoll- und Architekturdetails finden Sie im englischen Whitepaper: **[`docs/TECHNICAL_SOLUTION.en.md`](./docs/TECHNICAL_SOLUTION.en.md)**.

---

## 4. Danksagung an Werkzeuge, Projekte & Gleichgesinnte Volvo-Enthusiasten

> **Danke an Volvo, dass uns diese Autos zusammengebracht haben.** Es ist eine echte Freude, hier auf so viele gleichgesinnte, technikbegeisterte Volvo-Fahrer und Entwickler zu treffen – gemeinsam verfeinern wir unser Sensus-System Zeile für Zeile, um jede Fahrt **unterhaltsamer, sicherer und schöner** zu machen.

Herzlichen Dank an die folgenden Open-Source-Werkzeuge, Projekte und ihre Autoren (vollständige Einzelliste in [`NOTICE.en.md`](./NOTICE.en.md)):
- **[OpenIHU](https://github.com/x119/OpenIHU)** ([@x119](https://github.com/x119)) · **sasdallas/Sensus** *(repo no longer public)* ([@sasdallas](https://github.com/sasdallas)) · **[sensus-sdk](https://github.com/sls13n/sensus-sdk) / [vcm-simulator](https://github.com/sls13n/vcm-simulator)** ([@sls13n](https://github.com/sls13n))
- **[SPAppstore](https://github.com/aaayd/SPAppstore) / [SensusRemoteLogger](https://github.com/aaayd/SensusRemoteLogger)** ([@aaayd](https://github.com/aaayd)) · **[aoihu](https://github.com/venraij/aoihu)** ([@venraij](https://github.com/venraij)) · **[sensus-ihu-architecture](https://github.com/pengee/sensus-ihu-architecture) / [SensusProbe](https://github.com/pengee/SensusProbe)** ([@pengee](https://github.com/pengee)) · **[ihu-emmc-dump](https://github.com/elliotnash/ihu-emmc-dump)** ([@elliotnash](https://github.com/elliotnash))
- **[lysviewv2.0](https://github.com/Lystic317/lysviewv2.0)** ([@Lystic317](https://github.com/Lystic317) / [@Zephyre195](https://github.com/Zephyre195)) · **[Sensus-CarPlay-Core](https://github.com/nis057489/Sensus-CarPlay-Core)** ([@nis057489](https://github.com/nis057489)) · **[Nordlys](https://github.com/mortymortmort/Nordlys)** ([@mortymortmort](https://github.com/mortymortmort))
- **[vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** ([@madboydwg](https://github.com/madboydwg)) · **[vbfdecode](https://github.com/consp/vbfdecode)** ([@consp](https://github.com/consp)) · **[vbf_extractor](https://github.com/gorgiaxx/vbf_extractor)** ([@gorgiaxx](https://github.com/gorgiaxx)) · **[sensus-slint](https://github.com/AYastrebov/sensus-slint)** ([@AYastrebov](https://github.com/AYastrebov)) · **[LLVM/Clang](https://llvm.org/)** & **[squashfs-tools](https://github.com/plougher/squashfs-tools)**

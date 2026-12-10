# Predložak za Fazu 2: AI analiza i sanacija

Za svaku izabranu ranjivost kopirajte sekciju ispod i popunite je.
Svaku ranjivost pitajte u **novom chatu**, da AI ne vidi prethodne odgovore.

## Standardni prompt (isti za sve ranjivosti i sve AI alate)

Koristite isti tekst svaki put, da poređenje AI alata bude pošteno.

```
Ovo je isječak koda iz Python FastAPI aplikacije i nalaz sigurnosnog skenera.

NALAZ:
<zalijepite nalaz iz izvještaja: alat, ID pravila, poruku, liniju>

KOD:
<zalijepite samo ranjivu funkciju ili blok, ne cijeli fajl>

1. Objasni sigurnosni rizik i kako bi ga napadač konkretno iskoristio
   (primjer zahtjeva ili payloada).
2. Predloži siguran kod (secure coding zakrpu) koji zadržava postojeću
   funkcionalnost. Navedi ako zakrpa traži izmjene i van ovog isječka.
```

---

## Ranjivost: <naziv, npr. V1 SQL injection>

| Polje | Vrijednost |
|---|---|
| Član tima | |
| Alat koji ju je našao | |
| Pravilo / alert ID | |
| Ozbiljnost (prije) | |
| OWASP 2025 / CWE | |
| AI alat(i) | npr. Claude, ChatGPT, Copilot Autofix |

**Prompt:** (tačan tekst ili screenshot)

**Odgovor AI-a:** (screenshot + kratak sažetak)

**Ocjena odgovora:**

| Pitanje | Da / Ne | Komentar |
|---|---|---|
| Objašnjenje rizika tačno? | | |
| Primjer napada realan? | | |
| Zakrpa rješava uzrok, a ne samo simptom? | | |
| Zakrpa je sigurna (ne otvara novi propust)? | | |
| Kod radi bez izmjena (iz 1. pokušaja)? | | |
| Funkcionalni testovi prolaze? | | |
| Sigurnosni test prolazi? | | |
| Skener više ne prijavljuje nalaz? | | |
| Izmišljene verzije, funkcije ili biblioteke? | | |

**Ručne korekcije:** (šta ste morali promijeniti i zašto)

**PR / commit:** (link)

---

## Na šta tipično pazite

- **SQL injection:** parametrizovani upit (`?`), a ne "čišćenje" inputa ili escapeovanje navodnika. Za LIKE pretragu se `%` dodaje u vrijednost parametra, a ne u SQL string.
- **Hardcoded secret:** ključ mora doći iz `os.environ` ili GitHub Secrets. Premještanje u `config.py` nije zakrpa. Dodatno: stari ključ je već u git historiji, pa ga treba **rotirati**, a ne samo ukloniti iz koda.
- **Ranjiva biblioteka:** provjerite na PyPI da predložena verzija postoji i da je zakrpljena.
- **XSS:** `html.escape()` ili Jinja2 sa `autoescape=True`. Ručna zamjena `<` i `>` nije dovoljna (atributi, navodnici).
- **Security headeri:** prestrog CSP može pokvariti `/docs`.
- **Greške:** traceback treba logovati na serveru, a korisniku vratiti generičku poruku. Pazite da AI ne "popravi" tako što proguta sve greške i vrati 200.
- **Copilot Autofix:** na CodeQL alertu u Security tabu kliknite "Generate fix". Uporedite ga sa odgovorom iz chata za istu ranjivost.

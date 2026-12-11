# Лабораторна робота №4 — NVD API та автоматизоване тестування

Консольна утиліта шукає запис CVE в NVD CVE API 2.0 (або в локальному
JSON-файлі), застосовує правило варіанта та друкує JSON-звіт.

**Варіант: 2.** Правило: `baseScore >= 8.0` **і** `attackComplexity == "LOW"`
у тій самій вибраній оцінці CVSS v3.1 (`review`, інакше `other`).

Номер варіанта береться з `shared/student.py` (`VARIANT_NUMBER`).

## Встановлення (macOS / Linux)

З кореня репозиторію (потрібен Python 3.12+):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Один ручний запит до NVD (за потреби — з необов'язковим ключем у змінній
середовища, ключ не зберігайте у файлах проєкту):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
export NVD_API_KEY="..."   # необов'язково
```

Коди завершення: `0` — звіт сформовано (зокрема `not_found`,
`insufficient_data`, `rejected`); `1` — помилка отримання, читання або
перевірки даних; `2` — неправильні аргументи чи номер варіанта.
У stdout друкується лише JSON-звіт, повідомлення про помилки — у stderr.

## Формат звіту

Ключі: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`,
`score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`),
`observed`, `decision`. Відсутні значення — `null`.
`decision`: `not_found`, `rejected`, `insufficient_data`, `review`, `other`.

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: `tests/conftest.py` забороняє
`requests.sessions.Session.request` і видаляє `NVD_API_KEY` перед кожним тестом.

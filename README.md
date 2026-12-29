# `152fz-site-audit` — Zero-Dependency 152-FZ Technical Pre-Check CLI

Лёгкая CLI-утилита на чистом Python 3.10+ (без внешних пакетов) для быстрой технической проверки сайта на типовые риски **152-ФЗ**: трансграничные скрипты и шрифты, отсутствие политики ПДн, HTTPS и чекбокс согласия в формах.

> *Важно: это автоматическая техническая предпроверка первичного HTML, а не юридическое заключение.*

## Что проверяет

- HTTPS и итоговый редирект
- Внешние зарубежные ресурсы: шрифты, системы аналитики, тег-менеджеры, пиксели, встроенные видеоплееры, виджеты обратной связи и сторонние антибот-формы (полный список сигнатур — в `audit_152fz.py`)
- Наличие ссылки на Политику конфиденциальности / обработку ПДн
- Наличие чекбокса согласия в контактных/лид-формах (`<form>` с `tel`/`email`/`phone`/`name`)

## Использование

```bash
python3 audit_152fz.py https://example.ru
python3 audit_152fz.py https://example.ru --json
```

## Интерактивная веб-версия и материалы

- Онлайн чек-лист проверки ИИ и сайта по 152-ФЗ: [damir-it.ru/tools/152-fz-check](https://damir-it.ru/tools/152-fz-check)
- Статья о внедрении ИИ и RAG в контуре 152-ФЗ: [damir-it.ru/journal/vnedrenie-ii-agentov-rag-152-fz](https://damir-it.ru/journal/vnedrenie-ii-agentov-rag-152-fz)
- Автор: **Дамир Янтынов** — [damir-it.ru/about](https://damir-it.ru/about)

## English Summary

Zero-dependency Python 3.10+ CLI tool to pre-scan public websites for common Russian **152-FZ** data-residency technical indicators (HTTPS, external trackers/fonts/widgets, privacy policy link presence, and lead-form consent checkboxes). Supports plain-text and `--json` output.

## License

MIT — © 2026 Damir Yantynov.

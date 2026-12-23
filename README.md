# Rulesets

Автоматически обновляемые доменные и IP-списки для Xray/V2Ray (включая роутеры), а также список Android-пакетов для INCY. Один workflow скачивает исходники, публикует текстовые списки и собирает из них DAT.

## Где что находится

| Ветка | Содержимое | Назначение |
|---|---|---|
| `main` | `.github/workflows/`, `.ci/`, `data/`, `apps.txt` | Сборка, точка расширения локальными списками и список приложений |
| `sources` | `geosite/*.list`, `geoip/*.list`, `asn/<ASN div 1000>/as<ASN>.list` | Развёрнутые текстовые категории без `include:` и IPv4-сети каждой автономной системы |
| `xray-rulesets` | `geosite.dat`, `geoip.dat`, `*.hash` | Выбранные клиентские категории для Xray/V2Ray |
| `server` | `geosite.dat`, `geoip.dat`, `*.hash` | Отдельный серверный набор блокировок |

Ветки с результатами отделены от кода, чтобы клиенты скачивали только данные. В каждой из трёх выходных веток сохраняется не больше трёх последних снимков; публикация защищена `--force-with-lease` от перезаписи чужого обновления. Ветка `mihomo-rulesets` больше не обновляется (сборка MRS удалена) и оставлена только для совместимости со старыми ссылками. Также заморожена `xray-router-rulesets`: роутер теперь использует клиентские `xray-rulesets`.

### Код

- [`.github/workflows/sources.yml`](.github/workflows/sources.yml) — загрузка исходников, сборка и публикация текстовых списков и DAT.
- [`.github/workflows/apps.yml`](.github/workflows/apps.yml) — независимое обновление `apps.txt`.
- [`.ci/lists.py`](.ci/lists.py) — адреса всех источников, минимальные размеры списков и сборка ветки `sources`.
- [`.ci/optimize.py`](.ci/optimize.py) — нормализация доменов, рекурсивные `include:` с атрибутами, удаление перекрытий и агрегация CIDR.
- [`.ci/dat.py`](.ci/dat.py) — состав и сборка `geosite.dat` и `geoip.dat`; [`check_regexps.go`](.ci/check_regexps.go) проверяет, что регулярные выражения компилируются в Go, как в Xray.
- [`.ci/publish.sh`](.ci/publish.sh) — публикация папки в ветку и очистка кеша jsDelivr; [`tree.py`](.ci/tree.py) быстро записывает папку в Git.
- [`.ci/build_apps.py`](.ci/build_apps.py) — извлечение Android-пакетов, сортировка и удаление повторов без изменения регистра.
- [`.ci/publish.py`](.ci/publish.py) — защита от перезаписи чужого обновления и ограничение истории выходных веток.
- [`data/`](data/README.md) — точка расширения локальными доменными и IP-списками. Сейчас там только `torrent-extra`, переопределений нет.

## Откуда берутся списки

Полные URL и выходные имена перечислены в `.ci/lists.py`.

| Источник | Что используется |
|---|---|
| [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) | Все доменные категории с рекурсивным разворачиванием включений |
| [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip), ветка `release` | Текстовые GeoIP-категории |
| [Re-filter-lists](https://github.com/1andrevich/Re-filter-lists) | Доменные и IP-списки `refilter`, `refilter-community` |
| [itdoginfo/allow-domains](https://github.com/itdoginfo/allow-domains) | `russia-inside`, `google-ai`, категории и сервисы `allow-*` |
| [Davoyan/xray-routing](https://github.com/Davoyan/xray-routing) | `davoyan-banned`, `davoyan-category-ru`, `davoyan-ru`, `davoyan-apple`; `wl` = `domains/wl-ru.txt` (атрибуты `@…` отбрасываются) и `ips/wl-ru.txt` |
| [OISD](https://github.com/sjhgvr/oisd), [HaGeZi TIF](https://github.com/hagezi/dns-blocklists) | `oisd-big`, `oisd-small`, `tif-full`; их объединение `abuse-full` = OISD Big + TIF Full |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | IPv4-категория `geoip/abuse.list` |
| [newTrackon](https://newtrackon.com) `api/live`, [ngosang/trackerslist](https://github.com/ngosang/trackerslist) `trackers_all.txt` | Хосты живых публичных трекеров для `torrent-trackers` |
| [v2fly/geoip](https://github.com/v2fly/geoip), ветка `release` | `geoip/private.list` с IPv4 и IPv6 |
| [Davoyan/mihomo-rule-sets](https://github.com/Davoyan/mihomo-rule-sets) | `additional-telegram-domains`, `additional-telegram-ips` |
| [legiz-ru/sb-rule-sets](https://github.com/legiz-ru/sb-rule-sets) | IP голосовых серверов Discord: `discord-voice` |
| [ipverse/as-ip-blocks](https://github.com/ipverse/as-ip-blocks) | IPv4-сети автономных систем: `asn/` |
| [legiz-ru/mihomo-rule-sets](https://github.com/legiz-ru/mihomo-rule-sets) | Android-пакеты RU-приложений и торрент-клиентов для `apps.txt` |

Локальные файлы `data/geosite/` и `data/geoip/` применяются после внешних источников: **совпавшее имя заменяет категорию, а не дополняет её**. Собственный список сейчас один — `torrent-extra`; `nexusmods` полностью берётся из v2fly. Категории с одинаковым содержимым, но разными upstream-именами сохраняются для совместимости.

### Состав DAT

| Набор | `geosite.dat` | `geoip.dat` |
|---|---|---|
| Клиентский `xray-rulesets` | `wl`, `category-ru`, `banned`, `private`, `youtube`, `torrent-trackers`, `refilter`, `refilter-community`, `russia-inside`, `category-ai-!cn`, `category-porn`, `speedtest`, `discord`, `telegram`, `additional-telegram-domains`, `category-ip-geo-detect` | `wl`, `ru`, `apple`, `private`, `discord-voice`, `cloudflare`, `telegram`, `additional-telegram-ips` |
| Серверный `server` | `oisd-big`, `tif-full`, `torrent-trackers` | `abuse` |

Клиентские `category-ru`, `banned`, `ru`, `apple` берутся из соответствующих `davoyan-*` списков, а `youtube` — из категории v2fly. Объединённый `abuse-full` остаётся текстовой категорией и доступен конвертерам, но в серверный DAT не включается: OISD и TIF там разделены. `torrent-trackers` (клиентский и серверный DAT) = v2fly `category-public-tracker` + `torrent-extra` + хосты newTrackon/ngosang (без IP).

## Почему преобразования разделены

- В `sources` сохраняются типы `domain:`, `full:`, `keyword:`, `regexp:`. Повторы и доменные перекрытия внутри категории сокращаются; одинаковые категории с разными именами автоматически не удаляются — имена могут использовать внешние клиенты.
- Сведение перекрытий между разными типами правил применяется отдельно при сборке Xray DAT. Иначе правило `keyword:` могло бы удалить домен из текстового списка, который нужен другим потребителям `sources`.
- IPv6 сохраняется в GeoIP `private`; из остальных IP-категорий удаляется намеренно.
- DAT собирается при каждом запуске; если содержимое не изменилось, новый снимок не публикуется. В `*.hash` лежит SHA-256 соответствующего DAT.
- Источник, перечисленный в `.ci/lists.py`, если он не скачался или пуст, останавливает сборку до публикации: во всех ветках остаётся предыдущая версия. Отдельные категории v2fly и Loyalsoldier так не проверяются (кроме `category-public-tracker`, части `torrent-trackers`): пустая попадёт в `sources`, а удалённая в upstream исчезнет оттуда. DAT, в который такая категория входит напрямую, не обновится; подключённая через `include:` лишь уменьшит общую категорию. Для крупных списков так же действует минимальный размер; у небольших он равен 1, и частичное усечение там не ловится. Если источник уменьшился намеренно, снизьте минимум в `.ci/lists.py`. Отдельные некорректные строки пропускаются с записью в журнале.
- Ошибка сборки или публикации одного DAT-набора не мешает обновить другой.

## Обновление

`Build lists and DAT files` запускается ежедневно в **00:00 UTC**, вручную и при изменении своего workflow, `.ci/` или `data/` в `main`. Ручной запуск на другой ветке только собирает файлы и ничего не публикует.

`Update INCY Android apps` работает отдельно, ежедневно в **00:15 UTC**, вручную и при изменении своих входных скриптов. Обновляет только `apps.txt` обычным коммитом в `main`; в список попадают уникальные Android-пакеты, а не Windows-процессы.

В workflow используются Ubuntu `26.04` и предустановленные в нём Python и Go. Action checkout следует плавающей major-метке **`@v7`** и получает обновления внутри неё автоматически.

## Скачивание

Примеры для этого репозитория:

```text
# Клиентские DAT
https://raw.githubusercontent.com/sweep7125/rulesets/xray-rulesets/geosite.dat
https://raw.githubusercontent.com/sweep7125/rulesets/xray-rulesets/geoip.dat

# Отдельная категория
https://raw.githubusercontent.com/sweep7125/rulesets/sources/geosite/wl.list

# Список Android-пакетов INCY
https://cdn.jsdelivr.net/gh/sweep7125/rulesets@main/apps.txt

# Серверные DAT
https://raw.githubusercontent.com/sweep7125/rulesets/server/geosite.dat
https://raw.githubusercontent.com/sweep7125/rulesets/server/geoip.dat
```

Большой серверный `geosite.dat` превышает лимит jsDelivr **20 MB**: для него используйте GitHub Raw. После изменения DAT и `apps.txt` workflow запрашивают очистку CDN-кеша.

## Локальные инструменты

Нужен Python **3.13** или новее (в Ubuntu runner — 3.14); для сборки DAT ещё Go. Внешних зависимостей нет.

```sh
# Преобразовать простой список доменов в Xray-текст
python3 .ci/optimize.py clean input.txt output.list
```

Полную сетевую сборку и публикацию выполняют GitHub Actions. Тесты, локальные конфигурации и рабочие заметки в репозитории не публикуются.

# Страница пользователя AutoVPN

`client.jsx` отвечает за интерактивные блоки личного кабинета. Гайды и интеграция PWA остаются в шаблонах FastAPI. Без JavaScript сервер показывает ссылки и формы старого кабинета.

После правок обновите пакет, который раздаёт FastAPI:

```sh
npm ci --prefix frontend/client
npm run build --prefix frontend/client
```

Коммитьте `app/static/client.js` вместе с исходником. На VPS для установки AutoVPN достаточно Python.

### Запуск AmneziaVPN с компьютера

Ссылка `autovpn-amnezia://open` запускает установленные пользователем клиент и
локальный обработчик. Ключ копируется отдельно и вставляется в AmneziaVPN.
В системную ссылку ключ и адрес подписки не входят.

Настройка относится к текущему пользователю. Для удаления обработчика на macOS
удалите `~/Applications/AutoVPN Amnezia Launcher.app`. На Windows удалите
`HKCU\Software\Classes\autovpn-amnezia`. На Linux удалите
`org.autovpn.AmneziaOpen.desktop` из каталога приложений пользователя и запись
`x-scheme-handler/autovpn-amnezia` из его списка приложений по умолчанию.

### Иконки клиентов нового кабинета

Используются PNG из репозиториев [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev),
[NekoBox](https://github.com/MatsuriDayo/NekoBoxForAndroid),
[v2rayNG](https://github.com/2dust/v2rayNG) и [AmneziaVPN](https://github.com/amnezia-vpn/amnezia-client).

# Страница пользователя AutoVPN

`client.jsx` отвечает за интерактивные блоки личного кабинета. Гайды и интеграция PWA остаются в шаблонах FastAPI. Без JavaScript сервер показывает ссылки и формы старого кабинета.

После правок обновите пакет, который раздаёт FastAPI:

```sh
npm ci --prefix frontend/client
npm run build --prefix frontend/client
```

Коммитьте `app/static/client.js` вместе с исходником. На VPS для установки AutoVPN достаточно Python.

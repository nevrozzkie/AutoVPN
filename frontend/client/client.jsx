import React, { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { createPortal } from "react-dom";
import { animateDisclosures } from "./disclosures.js";

const jsonHeaders = { Accept: "application/json" };
const pending = (state) => ["PENDING", "RUNNING"].includes(state?.status);
const purchaseWarning = "Будет создан новый платный сервер. IP изменится для всех пользователей. Продолжить?";
const clientPath = (data) => `/client/${encodeURIComponent(data.client.token)}`;

function CopyButton({ value, label = "Копировать", ...props }) {
  const [feedback, setFeedback] = useState("");
  const timer = useRef();
  useEffect(() => () => clearTimeout(timer.current), []);
  return <button type="button" className="secondary copy-action" data-feedback={feedback || undefined} {...props} onClick={async () => {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback("copied");
    } catch {
      setFeedback("error");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setFeedback(""), 1800);
  }}>
    <span aria-live="polite">
      <span key={feedback} className={feedback ? "client-copy-result" : undefined}>
        {feedback === "copied" ? "Скопировано ✓" : feedback === "error" ? "Не удалось скопировать" : label}
      </span>
    </span>
  </button>;
}

function KeyControls({ label, value, qr, revision }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [showQr, setShowQr] = useState(false);
  return <>
    <div className="credential-toolbar" role="group" aria-label={label}>
      <span className="credential-label">{label}</span>
      <CopyButton value={value}/>
      <button type="button" className="secondary" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
        {open ? "Скрыть" : "Показать"}
      </button>
      <button type="button" className="secondary" aria-expanded={showQr} aria-controls={id + "-qr"} onClick={() => setShowQr(!showQr)}>
        {showQr ? "Скрыть QR" : "QR-код"}
      </button>
    </div>
    <div id={id} className="credential-panel" hidden={!open}>
      <textarea readOnly aria-label={label} value={value}/>
    </div>
    <div id={id + "-qr"} className={showQr ? "qr is-visible" : "qr"}>
      {showQr && <img src={qr + (qr.includes("?") ? "&" : "?") + "v=" + encodeURIComponent(revision)} alt={`QR · ${label}`}/>}
    </div>
  </>;
}

function Action({ action, submit, children, confirm, compact = false, ...props }) {
  const [sending, setSending] = useState(false);
  return <form method="post" action={action} aria-busy={sending || undefined} {...props} onSubmit={async (event) => {
    event.preventDefault();
    if (sending || (confirm && !window.confirm(confirm))) return;
    const fields = new FormData(event.currentTarget, event.nativeEvent.submitter);
    setSending(true);
    try {
      await submit(action, fields);
    } finally {
      setSending(false);
    }
  }}>
    {children}
    {sending && !compact && <Progress>Отправляем…</Progress>}
  </form>;
}

function Progress({ children }) {
  return <span className="client-action-progress" role="status"><span className="client-spinner" aria-hidden="true"/>{children}</span>;
}

function Credentials({ state, base, submit }) {
  return <>
    {state && <>
      <p role="status">{state.status === "DONE"
        ? (state.revoked ? "Ссылки и конфиги отозваны." : "Доступ перевыпущен. Добавьте новую подписку и заново импортируйте конфиги на всех устройствах.")
        : "Старые ссылки закрыты. Отзыв уже импортированных конфигов ещё не подтверждён на всех серверах."}</p>
      <ul>{state.targets.map(target => <li key={target.name}>{target.name} — {target.done ? "применено" : "ожидает подтверждения"}</li>)}</ul>
      {pending(state) ? <p><Progress>Применяем изменения…</Progress></p> : state.status !== "DONE" && <>
        <p className="warning">{state.error_message}</p>
        <Action action={base + "/credentials/retry"} submit={submit}><button>Повторить применение отзыва</button></Action>
      </>}
    </>}
    {(!state || state.status === "DONE") && <>
      <p>Старые подписки и ключи VLESS, Hysteria и Amnezia закроются на основном сервере и всех сохранённых якорях. Подключения на всех устройствах потребуется настроить заново.</p>
      <p className="muted">Применение может кратко переподключить клиентов. На старых якорях с общим паролем Hysteria всем пользователям потребуется обновить профиль.</p>
      <p className="warn">Адрес кабинета сохранится. Если он утёк, попросите администратора заменить его.</p>
      <Action action={base + "/credentials"} submit={submit}>
        <label><input style={{ width: "auto" }} type="checkbox" name="confirm" value="true" required/> Подтверждаю отзыв старых ссылок и ключей на всех устройствах</label>
        <div className="actions">
          <button name="action" value="reissue">Отозвать старые и выдать новые</button>
          <button className="danger" name="action" value="revoke">Отозвать без выдачи новых</button>
        </div>
      </Action>
    </>}
  </>;
}

function Status({ data, base, submit, busy }) {
  const access = data.server_access;
  return <section id="vpn-status">
    <div className="section-title">
      <h2>Статус VPN</h2>
      <Action action={base + "/protocols/refresh" + (data.selected_device.legacy ? "" : `?device=${data.selected_device.id}`)} submit={submit} compact>
        <button className="status-refresh" aria-label="Обновить статус VPN" title="Обновить статус VPN" disabled={busy}><span className="client-refresh-icon" aria-hidden="true">↻</span></button>
      </Action>
    </div>
    <ul className="protocol-list">
      <li className="server-access-row"><strong>Доступ к серверу</strong><span aria-hidden="true"> — </span>
        {access.status === "UP" ? <span className="ok">Доступен</span> : access.status === "DOWN" ? <span className="bad">Недоступен</span> : <span className="muted">Нет данных</span>}
        <span className="muted access-port">SSH, порт {access.port}</span>
      </li>
      {data.protocols.map(protocol => <li key={protocol.key}>
        <strong>{protocol.key === "amnezia" ? "Amnezia" : protocol.name}</strong><span aria-hidden="true"> — </span>
        {protocol.client_status === "OK" ? <span className="ok">ОК</span>
          : protocol.client_status === "FAILED" ? <span className="bad">Не работает</span>
          : <span className="muted">Не проверено</span>}
      </li>)}
    </ul>
    <div className="vpn-meta muted">
      <p>TCP-проверка порта {access.port} с панели: {data.server_checked_at_label || "ещё не выполнялась"}.</p>
      <p>IP: <code>{data.current_ip}</code></p>
      <p>Конфиг обновлён: {data.config_updated_at_label || "нет данных"}</p>
      <p>Последняя проверка: {data.protocols_checked_at_label || "ещё не выполнялась"}</p>
    </div>
  </section>;
}

function ImportDialog({ label, title, children }) {
  const titleId = useId();
  const dialog = useRef(null);
  return <>
    <button type="button" className="connection-primary" aria-haspopup="dialog" onClick={() => dialog.current.showModal()}>{label}</button>
    <dialog ref={dialog} aria-labelledby={titleId}>
      <h2 id={titleId}>{title}</h2>
      {children}
      <form method="dialog" className="downloads"><button className="secondary">Закрыть</button></form>
    </dialog>
  </>;
}

function ManualImport({ value, label, copyLabel, children }) {
  return <details className="technical-details">
    <summary>Добавить вручную</summary>
    <div>
      <p className="muted">{children}</p>
      <CopyButton value={value} label={copyLabel}/>
      <textarea className="import-value" readOnly aria-label={label} value={value} onFocus={(event) => event.target.select()}/>
    </div>
  </details>;
}

function Connections({ data }) {
  const [tab, setTab] = useState("subscription");
  const tabs = [{ id: "subscription", title: "Подписка" }, { id: "keys", title: "Ключи вручную" }];
  return <section>
    <h2>{data.vless_enabled && data.hysteria_enabled ? "VLESS + Hysteria" : data.vless_enabled ? "VLESS" : "Hysteria"}</h2>
    <div role="tablist" aria-label="Способ подключения" className="connection-tabs">
      {tabs.map(({ id, title }) => <button key={id} type="button" role="tab" className={tab === id ? "is-active" : ""}
        id={`tab-${id}`} aria-controls={`connection-${id}`} aria-selected={tab === id} tabIndex={tab === id ? 0 : -1}
        onClick={() => setTab(id)} onKeyDown={(event) => {
          if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
          event.preventDefault();
          const target = event.key === "Home" ? "subscription" : event.key === "End" ? "keys" : tabs.find(item => item.id !== id).id;
          setTab(target);
          document.getElementById(`tab-${target}`).focus();
        }}>{title}</button>)}
    </div>
    <div id="connection-subscription" role="tabpanel" aria-labelledby="tab-subscription" hidden={tab !== "subscription"}>
      <ImportDialog label="Открыть в клиенте" title="Добавить подписку">
        <a className="button" href={data.hiddify_import_url} rel="noreferrer">Открыть в Hiddify ↗</a>
        <p className="muted device-hint">iPhone, iPad, Android, Windows, macOS и Linux</p>
        <div className="downloads">
          <a className="button secondary" href={data.neko_import_url} rel="noreferrer">NekoBox · Android ↗</a>
          <a className="button secondary" href="https://hiddify.com/app/How-to-install-Hiddify-app/" rel="noreferrer" target="_blank">Установить Hiddify</a>
        </div>
        <ManualImport label="Ссылка на подписку" value={data.subscription_url} copyLabel="Копировать ссылку">
          Если приложение не открылось, скопируйте ссылку и добавьте её как подписку в клиенте.
        </ManualImport>
      </ImportDialog>
      <KeyControls label="Подписка" value={data.subscription_url} qr={`/client/${data.access_token}/subscription.qr`} revision={data.vpn_revision}/>
      {[["Clash / Mihomo", "Скачать YAML", data.clash_url], ["sing-box", "Скачать JSON", data.sing_box_subscription_url]].map(([name, text, url]) =>
        <details key={name} className="technical-details"><summary>{name}</summary><div className="downloads">
          <a className="button secondary" href={url}>{text}</a><CopyButton value={url} label="Копировать ссылку"/>
        </div></details>
      )}
    </div>
    <div id="connection-keys" role="tabpanel" aria-labelledby="tab-keys" hidden={tab !== "keys"}>
      {Object.entries(data.connection_keys).map(([protocol, key]) => {
        const name = protocol === "vless" ? "VLESS" : "Hysteria";
        return <div key={protocol} className="connection-key">
          <div className="connection-key-header"><h3>{name}</h3><CopyButton value={key} aria-label={`Копировать ${name}`}/></div>
          <textarea value={key} readOnly spellCheck={false} aria-label={`Конфиг ${name}`}/>
        </div>;
      })}
      <p className="muted device-hint">Обновляйте ключ вручную после смены IP.</p>
    </div>
  </section>;
}

function Amnezia({ data, base, submit, navigate, busy, error, preview = false }) {
  const add = useRef(null);
  const remove = useRef(null);
  const selected = data.selected_device;
  const blocked = busy || !data.device_management_available;
  const run = (action, fields) => {
    return submit(action, fields, { anchor: "#amnezia-section" }).then((success) => {
      if (success) {
        add.current?.close();
        add.current?.querySelector("form")?.reset();
        remove.current?.close();
      }
    });
  };
  const Container = preview ? "div" : "section";
  return <Container id={preview ? undefined : "amnezia-section"}>
    {!preview && <h2>AmneziaVPN</h2>}
    <nav className="device-tabs" aria-label="Устройства AmneziaVPN">
      {data.amnezia_devices.filter(device => !device.legacy || data.amnezia_devices.length > 1).map(device => {
        const selectedTab = device.id === selected.id;
        const href = base + (preview ? "/preview" : "") + (device.legacy ? "" : `?device=${device.id}`) + "#amnezia-section";
        return <a key={device.id} className={`device-tab${selectedTab ? " is-active" : ""}`} aria-current={selectedTab ? "page" : undefined}
          href={href} onClick={(event) => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button) return;
            event.preventDefault();
            if (!busy && !selectedTab) navigate(href);
          }}>{device.name}{device.failed ? " · !" : ""}</a>;
      })}
      <button type="button" disabled={blocked} className={data.amnezia_devices.length > 1 ? "device-add" : undefined}
        aria-label="Добавить устройство" onClick={() => add.current.showModal()}>{data.amnezia_devices.length > 1 ? "+" : "Добавить устройство"}</button>
    </nav>
    {!data.device_management_available && <p className="muted device-hint">Управление устройствами временно недоступно, пока применяется конфигурация VPN.</p>}
    {data.amnezia_devices.some(device => device.failed) && <p className="warn">Изменение устройства не подтверждено. Обратитесь к администратору.</p>}
    {selected.ready ? <>
      {!preview && <ImportDialog label="Открыть в AmneziaVPN" title="Открыть AmneziaVPN">
        <p>Скопируйте ключ, откройте AmneziaVPN и нажмите «+» → «Вставить».</p>
        <div className="downloads">
          <CopyButton value={data.amnezia_vpn_key} label="Копировать ключ"/>
          <a className="button" href="autovpn-amnezia://open">Открыть AmneziaVPN на компьютере ↗</a>
        </div>
        <details className="technical-details">
          <summary>Настроить открытие на компьютере</summary>
          <div>
            <p>Запустите настройку один раз на компьютере с установленной AmneziaVPN.</p>
            <ul>
              <li><a href="/static/downloads/amnezia-open-macos.command" download>macOS</a> — в Терминале: <code>bash ~/Downloads/amnezia-open-macos.command</code>.</li>
              <li><a href="/static/downloads/amnezia-open-windows.ps1" download>Windows</a> — в меню файла выберите «Запустить с помощью PowerShell».</li>
              <li><a href="/static/downloads/amnezia-open-linux.sh" download>Linux</a> — в терминале: <code>sh ~/Downloads/amnezia-open-linux.sh</code>.</li>
            </ul>
          </div>
        </details>
        <div className="downloads">
          <a className="button secondary" href={data.amnezia_vpn_key} rel="noreferrer">Прямой импорт · Android ↗</a>
          <a className="button secondary" href={data.amnezia_vpn_download_url}>Скачать .vpn</a>
        </div>
        <details className="technical-details">
          <summary>Другой клиент</summary>
          <div className="downloads">
            <a className="button secondary" href={data.amnezia_hiddify_import_url} rel="noreferrer">Открыть AmneziaWG в Hiddify ↗</a>
          </div>
        </details>
      </ImportDialog>}
      <KeyControls label="Ключ AmneziaVPN" value={data.amnezia_vpn_key} qr={data.amnezia_qr_url} revision={data.vpn_revision}/>
      <div className="downloads">
        <a className="button secondary" href={data.amnezia_url}>Скачать .conf</a>
        {!selected.legacy && <button type="button" className="danger" disabled={blocked} onClick={() => remove.current.showModal()}>Удалить устройство</button>}
      </div>
    </> : selected.failed
      ? <p className="warn" role="status">Не удалось подтвердить изменение устройства. Нужна помощь администратора.</p>
      : <p><Progress>{selected.deleted ? "Отключаем устройство…" : "Готовим отдельный конфиг…"}</Progress></p>}
    <dialog ref={add} aria-labelledby="add-device-title">
      <h2 id="add-device-title">Новое устройство</h2>
      <p className="muted">Для него будет создан отдельный ключ AmneziaVPN.</p>
      {error && <p className="warn" role="alert">{error}</p>}
      <Action action={base + "/amnezia-devices"} submit={run}>
        <label htmlFor="device-name">Название</label>
        <input id="device-name" className="device-name-field" name="name" required maxLength={40} placeholder="Например, планшет" autoComplete="off"/>
        <div className="dialog-actions"><button type="button" className="secondary" onClick={() => add.current.close()}>Отмена</button><button disabled={busy}>Добавить</button></div>
      </Action>
    </dialog>
    <dialog ref={remove} aria-labelledby="delete-device-title">
      <h2 id="delete-device-title">Удалить {selected.name}?</h2>
      <p>Ключ этого устройства будет отключён. Остальные продолжат работать.</p>
      {error && <p className="warn" role="alert">{error}</p>}
      <Action action={`${base}/amnezia-devices/${selected.id}/delete`} className="dialog-actions" submit={run}>
        <button type="button" className="secondary" onClick={() => remove.current.close()}>Отмена</button>
        <button className="danger" disabled={busy}>Удалить устройство</button>
      </Action>
    </dialog>
  </Container>;
}

function IpChange({ data, base, submit, busy, embedded = false }) {
  const state = data.ip_change;
  const op = state.operation;
  if (!state.enabled && !op) return embedded ? <p className="muted">Смена IP недоступна для этой подписки. Обратитесь к администратору.</p> : null;
  const action = (label, decision, confirm) => <Action key={decision || "start"} action={base + "/ip-change" + (decision ? `/${op.id}/${decision}` : "")} submit={submit} confirm={confirm}>
    <button disabled={busy}>{label}</button>
  </Action>;
  const reconciled = op?.action_state === "RECONCILED";
  const unresolved = ["AMBIGUOUS", "TIMED_OUT"].includes(op?.status);
  let controls;
  if (state.busy) controls = <p><Progress>Идёт настройка VPN…</Progress></p>;
  else if (op?.action_state === "AWAITING_USER_REVIEW") controls = <>
    <p>Новый IP готов. Обновите подключение и проверьте его.</p>
    {action("Да, всё ок", "accept")}
    {action("Нет, сменить IP ещё раз", "retry", purchaseWarning)}
  </>;
  else if (state.can_retry_host_key) controls = <>
    <p>У нового сервера изменился SSH-ключ. Можно продолжить настройку без повторной покупки.</p>
    {action("Продолжить настройку сервера", "host-key")}
  </>;
  else if (op?.action_state === "SSH_UNREACHABLE") controls = <>
    <p>{op.error_message || "Новый сервер пока не отвечает. Текущее подключение сохранено."}</p>
    {action("Подождать ещё", "ssh-wait")}
    {action("Создать другой сервер", "ssh-retry", purchaseWarning)}
    {action("Отмена", "ssh-cancel")}
  </>;
  else controls = <>
    {op?.action_state === "CLEANUP_SCHEDULED" && <p>Удаление старых серверов назначено на {data.cleanup_at_label}. Обновите подключения до этого времени.</p>}
    {reconciled ? <p>Администратор проверил последнюю попытку смены IP.</p>
      : (unresolved || op?.status === "FAILED") && <p>
        {op.status === "FAILED" && ["NOT_STARTED", "REJECTED"].includes(op.purchase_state)
          ? "Смена IP не началась. Текущее подключение сохранено. Если провайдер отклонил оплату, потребуется пополнить баланс."
          : "Результат настройки не подтверждён. Текущее подключение сохранено. Нужна проверка администратора."}</p>}
    {state.pending_review ? <p>Ожидаем, пока другой пользователь проверит новое подключение.</p>
      : state.enabled && (reconciled || !unresolved) && action("Сменить IP", undefined, purchaseWarning)}
  </>;
  const content = <>
    <p>Создаёт новый платный сервер и меняет IP для всех. После смены обновите подписку или ключ.</p>
    {controls}
  </>;
  return embedded ? content : <section id="ip-change"><h2>Смена IP</h2>{content}</section>;
}

const checkLabels = { ok: "Доступно", error: "Ошибка", unknown: "Не проверено" };

function ThemeToggle() {
  return <button className="theme-toggle" type="button" aria-label="Переключить тему" title="Переключить тему" onClick={() => {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("autovpn-theme", theme); } catch {}
  }}>◐</button>;
}

function AppIcon({ name }) {
  return <img className="preview-app-icon" src={`/static/client-icons/${name}.png`} width="40" height="40" alt=""/>;
}

function PreviewDisclosure({ title, icons = [], id, children }) {
  return <details className="preview-card preview-disclosure" id={id}>
    <summary className="preview-summary">
      {icons.length > 0 && <span className="preview-icons">{icons.map(name => <AppIcon name={name} key={name}/>)}</span>}
      <span>{title}</span>
    </summary>
    <div className="preview-disclosure-body">{children}</div>
  </details>;
}

function PreviewStatus({ data, base, submit, busy, reportMismatch }) {
  const { chain, selected_device: device } = data;
  const hasCascade = Boolean(chain.cascade_ip);
  const directReachability = data.server_access.status === "DOWN" || data.protocols.some(p => p.client_status === "FAILED") ? "error"
    : data.protocols.some(p => p.client_status === "OK") ? "ok" : "unknown";
  const first = hasCascade ? chain.ru : directReachability;
  const second = chain.eu ?? "unknown";
  const checkedAt = hasCascade ? chain.checked_at_label : data.protocols_checked_at_label;
  return <section id="vpn-status" className="preview-card preview-status">
    <div className="section-title">
      <h2>Статус VPN</h2>
      <Action action={base + "/protocols/refresh" + (device.legacy ? "" : `?device=${device.id}`)} submit={submit} compact>
        <button className="secondary preview-refresh" disabled={busy} type="submit"><span className="client-refresh-icon" aria-hidden="true">↻</span> Обновить</button>
      </Action>
    </div>
    <div className={`preview-chain${hasCascade ? "" : " preview-chain-direct"}`}>
      <div className="preview-node"><span>Панель</span></div>
      <div className={`preview-link is-${first}`} role="img" aria-label={`Панель → ${hasCascade ? "каскад" : "EU"}: ${checkLabels[first]}`}><span>{first === "ok" ? "✓" : first === "error" ? "×" : "·"}</span></div>
      {hasCascade && <>
        <div className="preview-node"><span>Каскад</span><code>{chain.cascade_ip}</code></div>
        <div className={`preview-link is-${second}`} role="img" aria-label={`Каскад → EU: ${checkLabels[second]}`}><span>{second === "ok" ? "✓" : second === "error" ? "×" : "·"}</span></div>
      </>}
      <div className="preview-node"><span>EU</span><code>{chain.eu_ip}</code></div>
    </div>
    <p className="preview-status-meta muted">{checkedAt ? `Проверено ${checkedAt}` : "Проверка ещё не выполнялась"}
      {first === "error" ? <span className="bad"> · {hasCascade ? "Каскад не прошёл проверку" : "Прямой EU не прошёл проверку"}</span>
        : hasCascade && second === "error" ? <span className="bad"> · Переход на EU не прошёл проверку</span> : null}
    </p>
    <details className="preview-self-check">
      <summary className="preview-summary">Проверить соединение самостоятельно</summary>
      <div className="preview-self-body">
        <p>Включите VPN и откройте оба сайта. Сравните показанный IPv4 с адресами ниже.</p>
        <ul className="preview-site-checks">
          <li><a href="https://yandex.ru/internet/" target="_blank" rel="noopener noreferrer">Яндекс Интернетометр ↗</a><code>{chain.cascade_ip || chain.eu_ip}</code></li>
          <li><a href="https://2ip.io/" target="_blank" rel="noopener noreferrer">2ip.io ↗</a><code>{chain.eu_ip}</code></li>
        </ul>
        <button type="button" className="secondary" onClick={reportMismatch}>IP не совпадает</button>
      </div>
    </details>
  </section>;
}

function ClientPreview({ data, base, submit, busy, navigate, error }) {
  const [mismatch, setMismatch] = useState(false);
  const chainFailed = data.chain?.ru === "error" || data.chain?.eu === "error";
  const directFailed = !data.chain?.cascade_ip && data.server_access?.status === "DOWN";
  const protocolFailed = data.protocols?.some(protocol => protocol.client_status === "FAILED");
  const ipChange = data.ip_change;
  const operation = ipChange?.operation;
  const waitingForUser = ["AWAITING_USER_REVIEW", "SSH_UNREACHABLE"].includes(operation?.action_state);
  const cleanupScheduled = operation?.action_state === "CLEANUP_SCHEDULED" && Date.parse(ipChange.cleanup_at) > Date.now();
  const operationFailed = ["FAILED", "AMBIGUOUS", "TIMED_OUT"].includes(operation?.status);
  const showIPChange = mismatch || chainFailed || directFailed || protocolFailed || ipChange?.busy
    || ipChange?.can_retry_host_key || waitingForUser || cleanupScheduled || operationFailed;
  return <>
    <div className="page-top preview-top">
      <div><h1>{data.client.name}</h1>{!data.restricted && <span className="revision">VPN · версия {data.vpn_revision}</span>}</div>
      <button type="button" className="secondary preview-settings-button" aria-haspopup="dialog"
        onClick={() => document.getElementById("client-preview-settings").showModal()}><span aria-hidden="true">⚙</span> Настройки</button>
    </div>
    {createPortal(<div className="preview-settings-links">
      <ThemeToggle/>
      <a href={base}>Классический кабинет</a>
      {!data.restricted && <details className="technical-details"><summary>Подписка и безопасность</summary>
        <div><Credentials state={data.credential_state} base={base} submit={submit}/></div>
      </details>}
    </div>, document.getElementById("preview-settings-content"))}
    {error && <p className="warn" role="alert">{error}</p>}
    {data.restricted ? <section className="preview-card"><h2>Доступ VPN</h2><Credentials state={data.credential_state} base={base} submit={submit}/></section> : <>
      <PreviewStatus data={data} base={base} submit={submit} busy={busy} reportMismatch={() => setMismatch(true)}/>
      {showIPChange && <PreviewDisclosure title="Сменить IP" id="ip-change"><IpChange data={data} base={base} submit={submit} busy={busy} embedded/></PreviewDisclosure>}
      {data.sing_box_enabled && <>
        <PreviewDisclosure title="Clash / Mihomo" icons={["clash"]}>
          <div className="downloads"><CopyButton value={data.clash_url} label="Копировать ссылку Clash"/>
            <a className="button secondary" href={data.clash_url}>Скачать YAML</a></div>
        </PreviewDisclosure>
        <PreviewDisclosure title="NekoBox, v2rayNG и другие" icons={["nekobox", "v2rayng"]}>
          <p className="muted">Добавьте ссылку как подписку в клиенте VLESS или Hysteria.</p>
          <KeyControls label="Ссылка на подписку" value={data.subscription_url} qr={`/client/${data.access_token}/subscription.qr`} revision={data.vpn_revision}/>
        </PreviewDisclosure>
      </>}
      {data.amnezia_enabled && <PreviewDisclosure title="AmneziaVPN" icons={["amnezia"]} id="amnezia-section">
        <Amnezia data={data} base={base} submit={submit} navigate={navigate} busy={busy} error={error} preview/>
        {data.selected_device.ready && <div className="downloads"><a className="button secondary" href={data.amnezia_vpn_download_url}>Скачать .vpn</a></div>}
      </PreviewDisclosure>}
      {data.user_anchors.length > 0 && <PreviewDisclosure title="Якорные VPN">
        <div className="downloads">{data.user_anchors.map(anchor => <a className="button secondary" key={anchor.anchor_id}
          href={`/anchor/${anchor.anchor_id}${base}`}>{anchor.ip}</a>)}</div>
      </PreviewDisclosure>}
    </>}
  </>;
}

function App({ initial }) {
  const [data, setData] = useState(initial);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [denied, setDenied] = useState(false);
  const request = useRef(null);
  const base = clientPath(data);
  const preview = Boolean(initial.preview);
  const watching = !denied && (pending(data.credential_state) || data.amnezia_device_pending || data.ip_change?.busy);

  useLayoutEffect(() => {
    document.querySelector("[data-client-guides]").hidden = Boolean(data.restricted || denied);
  }, [data.restricted, denied]);

  async function load(url, { fields, anchor, historyMode, automatic } = {}) {
    if (request.current && !request.current.automatic && (fields || request.current.mutation)) return false;
    request.current?.controller.abort();
    const controller = new AbortController();
    const current = { controller, automatic, mutation: Boolean(fields) };
    request.current = current;
    if (!automatic) { setBusy(true); setError(""); }
    const timer = setTimeout(() => controller.abort("timeout"), fields ? 45000 : 15000);
    try {
      const response = await fetch(url, {
        method: fields ? "POST" : "GET",
        body: fields,
        headers: preview ? { ...jsonHeaders, "X-AutoVPN-View": "preview" } : jsonHeaders,
        cache: "no-store",
        signal: controller.signal,
      });
      if (response.status === 404 && (!fields || response.redirected)) {
        setDenied(true);
        setError("Ссылка больше недоступна. Обратитесь к администратору.");
        return false;
      }
      const result = await response.json();
      if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "Не удалось выполнить действие.");
      if (request.current !== current) return false;

      const target = new URL(response.url);
      if (preview && target.pathname === base) target.pathname += "/preview";
      if (result.selected_device?.legacy) target.searchParams.delete("device");
      target.hash = anchor || new URL(url, location.href).hash || location.hash;
      if (target.href !== location.href) {
        const mode = historyMode === "push" ? "pushState" : "replaceState";
        history[mode](null, "", target);
      }
      setData(result);
      setError("");
      return true;
    } catch (problem) {
      if (!controller.signal.aborted || controller.signal.reason === "timeout") {
        setError(automatic ? "Не удалось обновить состояние. Повторим проверку." :
          (controller.signal.aborted ? "Ответ не получен. Проверьте состояние перед повторной отправкой." : problem.message));
      }
      return false;
    } finally {
      clearTimeout(timer);
      if (request.current === current) {
        request.current = null;
        if (!automatic) setBusy(false);
      }
    }
  }

  useEffect(() => {
    const onHistory = () => load(location.href);
    window.addEventListener("popstate", onHistory);
    return () => window.removeEventListener("popstate", onHistory);
  }, []);

  useEffect(() => {
    if (!watching) return;
    let timer;
    let cancelled = false;
    let delay = 5000;
    async function update() {
      if (document.visibilityState === "visible" && !request.current) {
        const success = await load(location.href, { automatic: true });
        delay = success ? 5000 : Math.min(delay * 2, 30000);
      }
      if (!cancelled) timer = setTimeout(update, delay);
    }
    timer = setTimeout(update, delay);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [watching]);

  const submit = (action, fields, options) => load(action, { fields, ...options });
  if (denied) return <section><h1>Доступ VPN</h1><p role="alert">{error}</p></section>;
  if (preview) return <ClientPreview data={data} base={base} submit={submit} busy={busy} error={error}
    navigate={(url) => load(url, { historyMode: "push" })}/>;
  return <div aria-busy={busy}>
    <div className="page-top">
      <div><h1>{data.client.name}</h1>{!data.restricted && <span className="revision">VPN · версия {data.vpn_revision}</span>}</div>
      <ThemeToggle/>
    </div>
    <p className="muted"><a href={base + "/preview"} target="_blank" rel="noopener noreferrer">Открыть новый кабинет ↗</a></p>
    {error && <p className="warn" role="alert">{error}</p>}
    {data.restricted ? <section><h2>Доступ VPN</h2><Credentials state={data.credential_state} base={base} submit={submit}/></section> : <>
      {data.user_anchors.length > 0 && <section><h2>Якорные VPN</h2><div className="downloads">
        {data.user_anchors.map(anchor => <a className="button secondary" key={anchor.anchor_id} href={`/anchor/${anchor.anchor_id}${base}`}>Якорный VPN · {anchor.ip}</a>)}
      </div></section>}
      <section><details><summary>Подписка и безопасность</summary><Credentials state={data.credential_state} base={base} submit={submit}/></details></section>
      <Status data={data} base={base} submit={submit} busy={busy}/>
      {data.sing_box_enabled && <Connections data={data}/>}
      {data.amnezia_enabled && <Amnezia data={data} base={base} submit={submit}
        navigate={(url) => load(url, { historyMode: "push" })} busy={busy} error={error}/>}
      <IpChange data={data} base={base} submit={submit} busy={busy}/>
    </>}
  </div>;
}

const bootstrap = document.getElementById("client-page-data");
const initial = JSON.parse(bootstrap.textContent);
bootstrap.remove();
const root = document.getElementById("client-react-root");
createRoot(root).render(<App initial={initial}/>);
animateDisclosures(root, document.querySelector("[data-client-guides]"));

# AGENTS.md — WinCryptSSHAgent (форк tantra35)

Инструкции для AI-агентов и шпаргалка по неочевидным местам проекта.
Форк [buptczq/WinCryptSSHAgent](https://github.com/buptczq/WinCryptSSHAgent):
SSH-агент для Windows на Windows CryptoAPI (Go, systray на lxn/walk).

## Сборка

```cmd
build.cmd
```

- Скрипт использует `%MYTOOLSPATH%\go-1.23.x` и `%MYLIBSPATH%\Golang` (GOPATH).
- `build-embed-rsrc.cmd` перед сборкой перегенерирует `rsrc.syso` (манифест + иконка) через `rsrc`.
- Ключевой флаг: `-ldflags="-H windowsgui"` — **GUI-подсистема**. Следствия:
  - stdout/stderr не существуют, вывод теряется молча;
  - `log.Fatal` / паники невидимы — для диагностики нужен файловый лог;
  - консольный `go build` (без флага) даёт другое поведение при запуске с ярлыка.
- Быстрая проверочная сборка из bash: `export PATH="/c/Tools/go-1.25.x/bin:$PATH" && go build -ldflags="-H windowsgui" -o test.exe .` (go.mod требует Go ≥ 1.23).

## Запуск

```
WinCryptSSHAgent.exe [keys.ppk ...] [флаги]
```

- Позиционные аргументы — пути к PuTTY `.ppk` ключам (незашифрованные; зашифрованные молча пропускаются).
- Без конфига используется дефолтный набор из 6 сокетов (wsl, vsock, cygwin, named-pipe, pageant, xshell).
- Дефолтный конфиг: `WinCryptSSHAgent.yaml` **рядом с exe** (не в cwd). Явно заданный `--config` обязан существовать, отсутствие дефолтного — не ошибка (fallback на дефолтные сокеты).
- Флаги: `-v/-vvv` (verbose/debug), `-i` (установка Hyper-V сервиса), `-u` (удаление Hyper-V сервиса, undo для `-i`; после удаления нужен рестарт агента), `--disable-capi`, `--disable-pin-cache`, `--allow-multiple`, `--socket type=name|path`, `--no-socket name`, `--list-sockets`.
- Single-instance: Windows mutex `Local\WinCryptSSHAgent.Mutex`; второй экземпляр показывает MsgBox и завершается. `--allow-multiple` снимает запрет.

## Архитектура

- `main.go` — CLI (cobra), сборка приложений из конфига, systray, `acquireInstanceMutex`.
- `config/` — viper-конфиг: модель `Socket{type,name,path,keys,notify}`, 6 типов сокетов (`named-pipe`, `pageant`, `cygwin`, `wsl`, `xshell`, `vsock`), `Resolve()` (merge CLI-флагов поверх файла), `DefaultSockets()`.
- `app/` — реализации транспортов; единый интерфейс `app.App{Name, Run, Menu}`, фабрика `NewSocket`. Shutdown-паттерн везде одинаковый: горутина `l.Close()` по `ctx.Done()` + `errors.Is(err, net.ErrClosed)` → `wg.Wait()`. В pipe.go дополнительно проверяется `winio.ErrPipeListenerClosed`. Нюанс hvsock (`app/vsock.go`): закрытие `HvsockListener` прерывает AcceptEx с `winio.ErrFileClosed` («file has already been closed»), завёрнутым в `net.OpError` — `net.ErrClosed` НЕ матчится, проверять `errors.Is(err, winio.ErrFileClosed)`, иначе выход агента показывает ложный MsgBox «vsock Error».
- `sshagent/` — бэкенды ключей: `CAPIAgent` (Windows Certificate Store / смарт-карты), `KeyRingAgent` (ppk в памяти), `HVAgent` (Hyper-V), `WrappedAgent` (композиция: Sign/SignWithFlags пробует всех по очереди).
- `utils/` — утилиты (уведомления, pageant-протокол, WSL2, hyper-v, окно/clipboard).

`agent.Agent.Sign(key ssh.PublicKey, data []byte)`: `key` — публичный ключ-селектор (клиент выбирает из списка `List()`), реализация ищет соответствующий приватный и подписывает `data`.

## Грабли (важно!)

### WSL: сокет `wsl` не работает из WSL2 — это норма, использовать `vsock`

WSL2 **не поддерживает** connect() к Windows AF_UNIX-сокету через drvfs (`/mnt/c/...`):
файл-сокет виден, но connect даёт `ECONNREFUSED` немедленно (Windows-сторона при этом
жива). Это ограничение WSL2 (открытый feature request microsoft/WSL#5961, вечный,
state open с 2020). WSL1 — умеет. Не тратить время на «починку» wsl-сокета для WSL2.

Проверка, какая сторона сломана (проверенная методика, окт 2026):
1. Dial сокета с Windows-стороны (Go `net.Dial("unix", ...)`) — если OK, слушатель жив.
2. `ssh-add -l` из WSL c `SSH_AUTH_SOCK=/mnt/c/...` — ECONNREFUSED = ожидаемо для WSL2.
3. TCP WSL→Windows: 127.0.0.1 из WSL2 не маршрутится на хост (refused), а IP шлюза
   по умолчанию (`ip route show default`, напр. 172.20.224.1) — работает (listener
   должен слушать 0.0.0.0).

Правильный транспорт для WSL2 — **vsock** (`app/vsock.go`): агент слушает hvsock
wildcard (VMID=0, ServiceID из `winio.VsockServiceID(0x22223333)`), WSL-гость коннектится
`socket(AF_VSOCK).connect((2, 0x22223333))` (CID хоста = 2). Требования:
- ключ реестра `HKLM\...\GuestCommunicationServices\22223333-facb-11e6-bd58-64006a7986d3`
  (ставится флагом `-i` или пунктом трэя при отсутствии сервиса). `VSock.Run()`
  опрашивает ключ раз в 15с и поднимает слушатель сам, КАК ТОЛЬКО ключ появился —
  рестарт агента после установки не нужен (окт 2026);
- раньше выходил молча (return nil), и vsock не слушался до рестарта агента —
  диагноз при старом поведении: пробный `winio.ListenHvsock` тем же GUID извне;
  «bind OK» = агент НЕ слушает; «bind FAIL: Only one usage...» = агент слушает, всё ок;
- деинсталляция симметрична инсталляции: флаг `-u`/`--uninstall-hv-service` (main.go,
  `uninstallService`) и пункт трэя «Uninstall/Install WSL2 / vsock Service» — один
  пункт, действие решается по текущему состоянию ключа В МОМЕНТ КЛИКА: сервис есть →
  подтверждение + `-u`, сервиса нет → предложение установки + `-i` (self-elevation).
  Confirm об успехе — ОДИН (в vsock.go); `uninstallService` в main.go при успехе молчит,
  иначе трэй-флоу давал два MsgBox подряд.
- подпись пункта в трэе живая: watcher-горутина раз в 5с перепроверяет ключ и приводит
  пункты в соответствие состоянию: сервис ЕСТЬ → «Show WSL2/vsock Settings», «Check …
  Status», «Uninstall …»; сервиса НЕТ → остаются ТОЛЬКО «Install WSL2/vsock Service»
  (Show/Check скрываются через `Action.SetVisible`). walk прокидывает SetText/SetVisible
  в `SetMenuItemInfo`. После деинсталляции слушатель останавливается НЕМЕДЛЕННО:
  `stopServing()` закрывает stop-канал → `serveHvsock` выходит → poll-цикл `Run()`
  перезапустит слушатель, когда сервис снова появится. Поллинг (15с) — страховка для
  install/uninstall из CLI, трэй-путь останавливает сразу же.
- socat в Ubuntu WSL по умолчанию нет (и `sudo -n` без пароля нет). PYTHON-ФОЛБЭК
  УБРАН (решение юзера, окт 2026): скрипт из «Show Settings» требует socat как
  единственный вариант; при неудаче печатает внятную ошибку с рецептом
  (`sudo apt install socat`) и путём до лога `/tmp/wincrypt-relay.log`. У юзера
  socat поставлен и проверен end-to-end.

### cobra mousetrap — «процесс умирает через ровно 5 секунд» (уже исправлено, не рецидивировать)

CLI на cobra тянет зависимость `inconshreveable/mousetrap`. На Windows при запуске **двойным кликом / из ярлыка** (родительский процесс — `explorer.exe`) cobra печатает help (в GUI-бинарнике — в никуда), делает `time.Sleep(5 * time.Second)` и `os.Exit(1)`. Симптом: агент молча умирает через ровно 5 секунд при запуске с ярлыка, но нормально работает из консоли. Нет ни паники, ни WER-записи, ни Defender-детекта — чистый exit.

Фикс (в main.go): `cobra.MousetrapHelpText = ""` — ловушка отключена, GUI-приложение имеет право запускаться двойным кликом. При рефакторинге CLI не потерять.

Как ловить такие «тихие смерти»: текстовый лог в user-writable каталог (`%LOCALAPPDATA%\<app>\`), heartbeat-горутина раз в секунду + `runtime.Stack(all=true)` дампа на 2-й и 4-й секунде. Windows Event Log и WER при чистом `os.Exit` молчат; гипотеза «антивирус» проверять последней — сначала дамп стеков.

### Запуск из консоли ≠ запуск с ярлыка

Поведение GUI-приложения различается в зависимости от родительского процесса (explorer.exe / cmd / bash). Все тесты «запускается/не запускается» проводить обоими способами.

### Копирование бинаря поверх работающего экземпляра

`cp` в занятый exe падает с «Device or resource busy» — копия не обновляется, а ошибка легко пропустить. Перед деплоем: `taskkill /IM WinCryptSSHAgent.exe /F`. После копирования сверять md5.

### Shutdown и тайминги

Задержка при выходе устранена (раньше была ~5с — cap в main.go как safety net). Не возвращать блокирующие `Accept` без close-on-ctx и не путать `io.ErrClosedPipe` с `*net.OpError` (`errors.Is(err, net.ErrClosed)`).

### Совместимость ssh-клиентов

- msys-ssh (Git/usr/bin/ssh, OpenSSH 10.x) не умеет named pipe — cygwin-сокет тестировать им, named pipe — нативным `C:/Windows/System32/OpenSSH/ssh.exe` (9.5).
- **session-bind@openssh.com** (OpenSSH ≥ 8.9): клиент перед подписью привязывает агентную сессию extension-запросом; если агент ответил FAILURE — листинг работает, но подпись отклоняется (`ssh_agent_bind_hostkey: agent refused operation`). Симптом «листинг есть, аутентификации нет» — первым делом проверять это. Наш ответ: перехват в `Extension()` у `WrappedAgent`/`CAPIAgent` (SUCCESS без хранения привязки). Подробности и ссылки — комментарий к константам в `sshagent/server.go`.
- cygwin-транспорт — это TCP на localhost + файл-маркер с портом/UUID (см. `app/cygwin.go`); никакой «несовместимости MSYS AF_UNIX» нет.
- «Too many authentication failures» при многих ключах в агенте: на клиенте лечится `IdentitiesOnly yes` + `IdentityFile <ключ.pub>` (публичного достаточно — подписывает агент), сервер режет после `MaxAuthTries` (по умолчанию 6).

### Внешние агенты: pipe = одно подключение — один запрос

Внешние агенты (проверено на vkey `\\.\pipe\WinCryptSSHAgent-ssh-agent`) обслуживают РОВНО одно
запрос-ответ на подключение: persistent-соединение работает на первом List и виснет на втором;
подключение, простоявшее idle ~2с, виснет на первом же запросе. Симптом — ssh-add к внешнему
агенту напрямую работает, а через наш агент зависает. НЕ держать соединение: `pipeAgent`
(main.go) открывает свежее подключение на каждый запрос, с таймаутом 5с на roundtrip и
retry ≤2 раз (таймаут закрывает conn — это разблокирует повисшую горутину). В `WrappedAgent.List()`
внешние суб-агенты best-effort: их ошибка не должна ронять весь листинг.

- Проверка существования vkey-pipe — ТОЛЬКО `os.Stat` (не открывает соединение). Probe
  вида open+close травит инстанс one-shot-сервера: следующий реальный запрос виснет.
  (историческая проверка «ssh_get_authentication_socket» и т.п. — туда же).
- vkey заклинивает ПОД ЧЕРЕДОВАНИЕМ подключений (паттерн OK/HANG/OK даже на свежих
  one-shot-подключениях) и висит целиком, пока его не перезапустить. При зависании
  ssh через агент: сначала `taskkill /IM vkey.exe /F` и проверка напрямую
  (`ssh-add -l` с SSH_AUTH_SOCK на vkey-pipe), потом искать дальше.
- Потеря «второго запроса на том же соединении» наблюдалась ТОЛЬКО в Go-пробниках
  (клиент на os.OpenFile, Go 1.25/1.26): нативные клиенты (OpenSSH для Windows, msys ssh
  через cygwin) проходят полный цикл list+session-bind+sign стабильно — проверено 5/5
  на обеих реализациях accept в winio (форк-предподключение и upstream-синхронный).
  Не изобретать «транспортный баг агента», пока клиент в пробнике — Go.
- Диагностика протокола: временный `traceConn` в `sshagent/server.go` (логирует все
  байты соединений в ~/WCSA_DEBUG.log при WCSA_DEBUG=1). Ответы ServeAgent пишутся
  двумя Write (4 байта длины отдельно) — в трейсе их легко спутать.
- Грабль API: `windows.CommandLineToArgv` возвращает `*[8192]*[8192]uint16` — range без
  среза `[:argc]` ходит по nil-хвосту и падает с nil deref.

### Отладка агента (проверенная методика)

Тихая смерть/странное поведение GUI-процесса: текстовый лог в `%LOCALAPPDATA%` + heartbeat + `runtime.Stack(all=true)` дампы. Для разбора протокола агента — обёртка `loggingConn` вокруг conn (логировать типы сообщений: 11=list, 13=sign, 27=extension, ответы 6=success, 5=failure, 12=identities). Не предполагать «антивирус», пока не снят дамп стеков.

## Git / push

- Коммиты на русском, формат `[VKCSDEV-XXXXX] ...` — если работа привязана к Jira; в форке допустимо без (история: короткие русские темы).
- Push: `export GIT_SSH="C:/Tools/PuTTY/plink.exe"` + `"C:/Tools/Git/cmd/git.exe" -C <repo> push origin master`. Для работы plink агент должен быть запущен с ключами.
- Перед push делать `fetch`: владелец может аммендить/пушить коммиты параллельно; при non-fast-forward сравнивать деревья (`git diff A B --name-only`), force — только после сравнения.
- Владелец собирает бинарь сам (`build.cmd`); агент собирает только тестовые exe, не коммитит их.

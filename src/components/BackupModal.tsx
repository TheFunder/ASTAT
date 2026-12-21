import { useEffect, useState } from "react";
import { Icon } from "./Icons";

export function BackupModal({
  open,
  mode,
  onClose,
  onSubmit,
}: {
  open: boolean;
  mode: "export" | "import";
  onClose: () => void;
  onSubmit: (path: string, passphrase: string) => void;
}) {
  const [path, setPath] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (mode === "export" && !path) {
      const stamp = new Date().toISOString().slice(0, 10);
      setPath(`astat-backup-${stamp}.astatbak`);
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, mode, onClose, path]);

  if (!open) return null;

  const isExport = mode === "export";

  const handleSubmit = () => {
    const cleanPath = path.trim();
    if (!cleanPath) {
      setError("Укажите путь к файлу .astatbak");
      return;
    }
    if (passphrase.length < 8) {
      setError("Пароль должен содержать минимум 8 символов");
      return;
    }
    if (isExport && passphrase !== confirm) {
      setError("Пароли не совпадают");
      return;
    }
    setError(null);
    onSubmit(cleanPath, passphrase);
    setPassphrase("");
    setConfirm("");
    onClose();
  };

  return (
    <div
      className="modal-overlay"
      role="dialog"
      aria-modal="true"
      aria-label={isExport ? "Экспорт резервной копии" : "Импорт резервной копии"}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="modal-card glass-reactive w-[460px] max-w-full"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-body" style={{ padding: 22 }}>
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="section-label">
                {isExport ? "ШИФРОВАНИЕ · ASTATBAK1" : "ВОССТАНОВЛЕНИЕ · ASTATBAK1"}
              </div>
              <h2
                className="font-display font-semibold text-[18px] mt-1"
                style={{ color: "var(--text-1)" }}
              >
                {isExport ? "Экспорт копии (.astatbak)" : "Импорт копии (.astatbak)"}
              </h2>
            </div>
            <button
              type="button"
              className="gear-btn"
              onClick={onClose}
              aria-label="Закрыть"
            >
              <Icon name="close" size={14} />
            </button>
          </div>

          <p className="text-[12px] leading-relaxed mt-2" style={{ color: "var(--text-2)" }}>
            {isExport
              ? "Настройки, подписки, правила и цепочки будут зашифрованы алгоритмом AES-256-GCM (PBKDF2-HMAC-SHA256). Храните пароль отдельно."
              : "Укажите путь к зашифрованному файлу .astatbak и пароль, использованный при создании."}
          </p>

          <div className="mt-4 flex flex-col gap-2.5">
            <label className="flex flex-col gap-1">
              <span className="text-[11.5px]" style={{ color: "var(--text-2)" }}>
                Путь к файлу
              </span>
              <input
                value={path}
                onChange={(e) => {
                  setPath(e.target.value);
                  if (error) setError(null);
                }}
                className="input font-mono text-[11.5px]"
                placeholder="C:\...\astat-backup.astatbak"
                spellCheck={false}
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="text-[11.5px]" style={{ color: "var(--text-2)" }}>
                Пароль шифрования
              </span>
              <input
                type="password"
                value={passphrase}
                onChange={(e) => {
                  setPassphrase(e.target.value);
                  if (error) setError(null);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !isExport) {
                    e.preventDefault();
                    handleSubmit();
                  }
                }}
                className="input"
                placeholder="Минимум 8 символов"
                autoComplete="off"
              />
            </label>

            {isExport ? (
              <label className="flex flex-col gap-1">
                <span className="text-[11.5px]" style={{ color: "var(--text-2)" }}>
                  Повторите пароль
                </span>
                <input
                  type="password"
                  value={confirm}
                  onChange={(e) => {
                    setConfirm(e.target.value);
                    if (error) setError(null);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleSubmit();
                    }
                  }}
                  className="input"
                  placeholder="Повторите пароль"
                  autoComplete="off"
                />
              </label>
            ) : null}

            {error ? (
              <div className="text-[11.5px]" style={{ color: "var(--danger)" }}>
                {error}
              </div>
            ) : null}
          </div>

          <div className="flex items-center justify-end gap-2 mt-5">
            <button type="button" className="btn btn-glass h-[36px] px-4" onClick={onClose}>
              Отмена
            </button>
            <button type="button" className="btn btn-accent h-[36px] px-5" onClick={handleSubmit}>
              <Icon name={isExport ? "download" : "upload"} size={14} />
              {isExport ? "Экспортировать" : "Импортировать"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

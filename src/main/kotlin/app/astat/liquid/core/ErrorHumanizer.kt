package app.astat.liquid.core

enum class ErrorKind {
    NETWORK,
    SERVER,
    SUBSCRIPTION,
    TLS,
    KILL_SWITCH,
    ALLOW_LAN,
    EMPTY,
    PERMISSION,
    CONFLICT,
    GENERIC,
}

data class HumanizedError(
    val title: String,
    val message: String,
    val kind: ErrorKind,
    val detail: String? = null,
)

/**
 * Clean-room Russian error humanizer matching ASTAT Android ErrorHumanizer semantics.
 * Always redacts sensitive URIs/tokens/UUIDs before exposing any detail string.
 */
object ErrorHumanizer {
    private val httpCodeRegex = Regex("""\bHTTP\s*(\d{3})\b""", RegexOption.IGNORE_CASE)

    fun humanize(raw: String?): HumanizedError {
        val redacted = CitrusConfigBuilder.redactSensitive(raw?.trim().orEmpty())
        if (redacted.isEmpty()) {
            return HumanizedError(
                title = "Что-то пошло не так",
                message = "Операция не завершилась. Проверьте подключение к сети и попробуйте снова.",
                kind = ErrorKind.GENERIC,
            )
        }

        val lower = redacted.lowercase()
        val httpCode = httpCodeRegex.find(redacted)?.groupValues?.getOrNull(1)?.toIntOrNull()
        if (httpCode != null) {
            return when {
                httpCode >= 500 -> HumanizedError(
                    title = "Сервер временно недоступен",
                    message = "Сервер подписки вернул внутреннюю ошибку. Попробуйте обновить чуть позже.",
                    kind = ErrorKind.SERVER,
                    detail = "HTTP $httpCode",
                )
                httpCode == 401 || httpCode == 403 -> HumanizedError(
                    title = "Доступ к подписке отклонён",
                    message = "Срок действия ссылки истёк или доступ ограничен. Проверьте подписку у провайдера.",
                    kind = ErrorKind.SUBSCRIPTION,
                    detail = "HTTP $httpCode",
                )
                httpCode == 404 || httpCode == 410 -> HumanizedError(
                    title = "Подписка не найдена",
                    message = "По этому адресу больше нет конфигурации. Проверьте ссылку или импортируйте новую.",
                    kind = ErrorKind.SUBSCRIPTION,
                    detail = "HTTP $httpCode",
                )
                httpCode == 429 -> HumanizedError(
                    title = "Слишком частые запросы",
                    message = "Сервер ограничил частоту обновлений. Подождите минуту и повторите попытку.",
                    kind = ErrorKind.SERVER,
                    detail = "HTTP 429",
                )
                else -> HumanizedError(
                    title = "Не удалось загрузить данные",
                    message = "Сервер ответил неожиданно (HTTP $httpCode). Проверьте ссылку подписки.",
                    kind = ErrorKind.SERVER,
                    detail = "HTTP $httpCode",
                )
            }
        }

        return when {
            lower.contains("allow lan") || lower.contains("allow-lan") || lower.contains("парол") -> HumanizedError(
                title = "Требуется пароль Allow LAN",
                message = "Общий доступ по локальной сети заблокирован без надёжного пароля (минимум 12 символов).",
                kind = ErrorKind.ALLOW_LAN,
            )

            lower.contains("wfp") || lower.contains("kill switch") || lower.contains("astat_ks") -> HumanizedError(
                title = "Ошибка Kill Switch (WFP)",
                message = "Не удалось применить фильтры брандмауэра Windows. Запустите ASTAT от имени администратора.",
                kind = ErrorKind.KILL_SWITCH,
                detail = redacted.take(80),
            )

            lower.contains("конфликт") -> HumanizedError(
                title = "Обнаружен конфликт программ",
                message = redacted,
                kind = ErrorKind.CONFLICT,
            )

            lower.contains("x509") || lower.contains("certificate") || lower.contains("tls") || lower.contains("ssl") || lower.contains("crypto_error") -> HumanizedError(
                title = "Ошибка защищённого соединения",
                message = "Не удалось проверить сертификат TLS. Проверьте системное время или параметр «Отклонять insecure TLS».",
                kind = ErrorKind.TLS,
                detail = redacted.take(72),
            )

            lower.contains("timeout") || lower.contains("timed out") || lower.contains("таймаут") || lower.contains("тайм-аут") -> HumanizedError(
                title = "Превышено время ожидания",
                message = "Сервер отвечает слишком долго. Попробуйте другой узел или переключитесь на «Авто».",
                kind = ErrorKind.NETWORK,
                detail = redacted.take(72),
            )

            lower.contains("unknownhost") || lower.contains("не удалось разрешить") || lower.contains("unreachable") || lower.contains("connection refused") -> HumanizedError(
                title = "Нет подключения к сети",
                message = "Не удалось связаться с адресом. Проверьте интернет или обновите подписку через активный туннель.",
                kind = ErrorKind.NETWORK,
                detail = redacted.take(72),
            )

            lower.contains("не найдены серверы") || lower.contains("пустой список") || lower.contains("не распозна") -> HumanizedError(
                title = "Подписка не содержит серверов",
                message = "Формат ответа не распознан или список серверов пуст. Попробуйте обновить позже.",
                kind = ErrorKind.SUBSCRIPTION,
            )

            lower.contains("админ") || lower.contains("permission") || lower.contains("access is denied") || lower.contains("отказано в доступе") -> HumanizedError(
                title = "Требуются права администратора",
                message = "Для TUN, Zapret и Kill Switch (WFP) запустите ASTAT от имени администратора.",
                kind = ErrorKind.PERMISSION,
            )

            lower.contains("добавьте подписку") || lower.contains("нет валидных серверов") -> HumanizedError(
                title = "Нет доступных серверов",
                message = "Импортируйте подписку, URI или QR-код, чтобы начать подключение.",
                kind = ErrorKind.EMPTY,
            )

            else -> HumanizedError(
                title = "Не удалось выполнить операцию",
                message = redacted.take(140),
                kind = ErrorKind.GENERIC,
            )
        }
    }
}

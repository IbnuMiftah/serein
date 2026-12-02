package com.serein.app.domain

enum class PasswordStrength(val label: String) {
    NONE("None"),
    WEAK("Weak"),
    FAIR("Fair"),
    GOOD("Good"),
    STRONG("Strong")
}

data class PasswordChecklistResult(
    val hasMinLength: Boolean,
    val withinMaxLength: Boolean,
    val noControlChars: Boolean,
    val noPersonalInfo: Boolean,
    val notRepetitiveOrSequence: Boolean,
    val score: Int,
    val strength: PasswordStrength
) {
    val isValid: Boolean
        get() = hasMinLength && withinMaxLength && noControlChars && noPersonalInfo && notRepetitiveOrSequence
}

object PasswordChecklist {
    private const val MIN_CODE_POINTS = 12
    private const val MAX_CODE_POINTS = 128
    private const val MIN_PERSONAL_TOKEN_RUNES = 4

    fun evaluate(
        password: String,
        email: String = "",
        displayName: String = ""
    ): PasswordChecklistResult {
        if (password.isEmpty()) {
            return PasswordChecklistResult(
                hasMinLength = false,
                withinMaxLength = true,
                noControlChars = true,
                noPersonalInfo = true,
                notRepetitiveOrSequence = true,
                score = 0,
                strength = PasswordStrength.NONE
            )
        }

        val count = password.codePointCount(0, password.length)
        val hasMinLength = count >= MIN_CODE_POINTS
        val withinMaxLength = count <= MAX_CODE_POINTS
        val noControlChars = !containsControlCodePoints(password)
        val noPersonalInfo = !containsPersonalInfo(password, email, displayName)
        val notRepetitive = !isRepetitiveOrSequential(password)

        val bonusLong = count >= 16
        val passedRules = listOf(hasMinLength && withinMaxLength, noControlChars, noPersonalInfo, notRepetitive).count { it }
        val score = when {
            !hasMinLength -> 1
            passedRules < 4 -> 2
            !bonusLong -> 3
            else -> 4
        }
        val strength = when (score) {
            1 -> PasswordStrength.WEAK
            2 -> PasswordStrength.FAIR
            3 -> PasswordStrength.GOOD
            else -> PasswordStrength.STRONG
        }

        return PasswordChecklistResult(
            hasMinLength = hasMinLength,
            withinMaxLength = withinMaxLength,
            noControlChars = noControlChars,
            noPersonalInfo = noPersonalInfo,
            notRepetitiveOrSequence = notRepetitive,
            score = score,
            strength = strength
        )
    }

    private fun containsControlCodePoints(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val cp = s.codePointAt(i)
            if (Character.isISOControl(cp)) {
                return true
            }
            i += Character.charCount(cp)
        }
        return false
    }

    internal fun containsPersonalInfo(password: String, email: String, displayName: String): Boolean {
        val lowerPwd = password.lowercase()

        val trimmedEmail = email.trim()
        val atIdx = trimmedEmail.indexOf('@')
        if (atIdx > 0) {
            val local = trimmedEmail.substring(0, atIdx).lowercase()
            if (local.codePointCount(0, local.length) >= MIN_PERSONAL_TOKEN_RUNES && lowerPwd.contains(local)) {
                return true
            }
        }

        val tokenBuilder = StringBuilder()
        var i = 0
        while (i < displayName.length) {
            val cp = displayName.codePointAt(i)
            if (Character.isLetterOrDigit(cp)) {
                tokenBuilder.appendCodePoint(cp)
            } else if (tokenBuilder.isNotEmpty()) {
                val token = tokenBuilder.toString().lowercase()
                tokenBuilder.setLength(0)
                if (token.codePointCount(0, token.length) >= MIN_PERSONAL_TOKEN_RUNES && lowerPwd.contains(token)) {
                    return true
                }
            }
            i += Character.charCount(cp)
        }
        if (tokenBuilder.isNotEmpty()) {
            val token = tokenBuilder.toString().lowercase()
            if (token.codePointCount(0, token.length) >= MIN_PERSONAL_TOKEN_RUNES && lowerPwd.contains(token)) {
                return true
            }
        }
        return false
    }

    internal fun isRepetitiveOrSequential(password: String): Boolean {
        val lower = password.lowercase()
        val cps = IntArray(lower.codePointCount(0, lower.length))
        var idx = 0
        var offset = 0
        while (offset < lower.length) {
            val cp = lower.codePointAt(offset)
            cps[idx++] = cp
            offset += Character.charCount(cp)
        }
        val n = cps.size
        if (n < 4) return false

        for (blockLen in 1..4) {
            if (blockLen >= n) break
            var repeated = true
            for (i in blockLen until n) {
                if (cps[i] != cps[i % blockLen]) {
                    repeated = false
                    break
                }
            }
            if (repeated) return true
        }

        return isSequentialRun(cps)
    }

    private fun isSequentialRun(cps: IntArray): Boolean {
        val n = cps.size
        if (n < 4) return false

        val step = cps[1] - cps[0]
        if (step == 1 || step == -1) {
            var direct = true
            for (i in 2 until n) {
                if (cps[i] - cps[i - 1] != step) {
                    direct = false
                    break
                }
            }
            if (direct) return true
        }

        if (isCyclicRun(cps, '0'.code, '9'.code, 10)) return true
        return isCyclicRun(cps, 'a'.code, 'z'.code, 26)
    }

    private fun isCyclicRun(cps: IntArray, low: Int, high: Int, mod: Int): Boolean {
        for (cp in cps) {
            if (cp < low || cp > high) return false
        }
        val step = Math.floorMod(cps[1] - cps[0], mod)
        if (step != 1 && step != mod - 1) return false
        for (i in 2 until cps.size) {
            if (Math.floorMod(cps[i] - cps[i - 1], mod) != step) return false
        }
        return true
    }
}

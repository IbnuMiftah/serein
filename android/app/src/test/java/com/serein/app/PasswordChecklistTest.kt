package com.serein.app

import com.serein.app.domain.PasswordChecklist
import com.serein.app.domain.PasswordStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordChecklistTest {

    @Test
    fun enforcesTwelveCodePointMinimum() {
        val shortRes = PasswordChecklist.evaluate("short-11-ch")
        assertFalse(shortRes.hasMinLength)
        assertFalse(shortRes.isValid)
        assertEquals(PasswordStrength.WEAK, shortRes.strength)

        val exactTwelve = PasswordChecklist.evaluate("cedar-harbor")
        assertTrue(exactTwelve.hasMinLength)
        assertTrue(exactTwelve.isValid)
        assertEquals(PasswordStrength.GOOD, exactTwelve.strength)

        val sixteenStrong = PasswordChecklist.evaluate("cedar-harbor-quartz")
        assertTrue(sixteenStrong.isValid)
        assertEquals(PasswordStrength.STRONG, sixteenStrong.strength)
    }

    @Test
    fun detectsPersonalInfoFromEmailAndDisplayName() {
        val containsEmailLocal = PasswordChecklist.evaluate(
            password = "my-miftah-secret-passphrase",
            email = "Miftah@example.com",
            displayName = "Alex"
        )
        assertFalse(containsEmailLocal.noPersonalInfo)
        assertFalse(containsEmailLocal.isValid)

        val containsDisplayNameWord = PasswordChecklist.evaluate(
            password = "river-santiago-passphrase",
            email = "u1@example.com",
            displayName = "Jordan Santiago"
        )
        assertFalse(containsDisplayNameWord.noPersonalInfo)
        assertFalse(containsDisplayNameWord.isValid)

        // Short display-name words (< 4 chars) do not trigger false positives.
        val shortWordAllowed = PasswordChecklist.evaluate(
            password = "cedar-ali-forest-lantern",
            email = "u1@example.com",
            displayName = "Ali"
        )
        assertTrue(shortWordAllowed.noPersonalInfo)
        assertTrue(shortWordAllowed.isValid)
    }

    @Test
    fun rejectsRepetitiveBlocksAndSequentialRuns() {
        val repeatedChar = PasswordChecklist.evaluate("aaaaaaaaaaaa")
        assertFalse(repeatedChar.notRepetitiveOrSequence)
        assertFalse(repeatedChar.isValid)

        val repeatedBlock = PasswordChecklist.evaluate("abcdabcdabcd")
        assertFalse(repeatedBlock.notRepetitiveOrSequence)
        assertFalse(repeatedBlock.isValid)

        val ascendingLetters = PasswordChecklist.evaluate("abcdefghijkl")
        assertFalse(ascendingLetters.notRepetitiveOrSequence)
        assertFalse(ascendingLetters.isValid)

        val cyclicDigits = PasswordChecklist.evaluate("123456789012")
        assertFalse(cyclicDigits.notRepetitiveOrSequence)
        assertFalse(cyclicDigits.isValid)

        val descendingLetters = PasswordChecklist.evaluate("zyxwvutsrqpo")
        assertFalse(descendingLetters.notRepetitiveOrSequence)
        assertFalse(descendingLetters.isValid)
    }

    @Test
    fun rejectsControlCharacters() {
        val withNewline = PasswordChecklist.evaluate("valid-length\nnewline-pass")
        assertFalse(withNewline.noControlChars)
        assertFalse(withNewline.isValid)
    }
}

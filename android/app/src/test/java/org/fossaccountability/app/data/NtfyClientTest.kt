package org.fossaccountability.app.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NtfyClientTest {
    @Test
    fun parsesFossAcctPairingUri() {
        val uri =
            "fossacct://pair?url=https%3A%2F%2Fntfy.sh%2Ffa-abcdef0123456789&name=Kevin%27s%20Linux&role=partner&key=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val parsed = NtfyClient.parsePairingPayload(uri)
        assertNotNull(parsed)
        assertEquals("https://ntfy.sh", parsed!!.serverUrl)
        assertEquals("fa-abcdef0123456789", parsed.topic)
        assertEquals("Kevin's Linux", parsed.name)
        assertEquals("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", parsed.e2eeKey)
        assertFalse(parsed.isSelf)
        assertEquals("", parsed.token)
    }

    @Test
    fun parsesSelfRoleWithOptionalToken() {
        val uri = "fossacct://pair?url=https%3A%2F%2Fntfy.example.org%2Ffa-1234&role=self&token=tk_secret"
        val parsed = NtfyClient.parsePairingPayload(uri)
        assertNotNull(parsed)
        assertEquals("https://ntfy.example.org", parsed!!.serverUrl)
        assertEquals("fa-1234", parsed.topic)
        assertTrue(parsed.isSelf)
        assertEquals("tk_secret", parsed.token)
    }

    @Test
    fun parsesPlainHttpsNtfyUrl() {
        val parsed = NtfyClient.parsePairingPayload("https://ntfy.sh/fa-998877")
        assertNotNull(parsed)
        assertEquals("https://ntfy.sh", parsed!!.serverUrl)
        assertEquals("fa-998877", parsed.topic)
        assertFalse(parsed.isSelf)
    }

    @Test
    fun rejectsBlankInput() {
        assertNull(NtfyClient.parsePairingPayload("   "))
    }
}

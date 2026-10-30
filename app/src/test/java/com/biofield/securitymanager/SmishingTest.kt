package com.biofield.securitymanager

import com.biofield.securitymanager.engine.smishing.Levenshtein
import com.biofield.securitymanager.engine.smishing.LexiconMatcher
import com.biofield.securitymanager.engine.smishing.SmishingAnalyzer
import com.biofield.securitymanager.engine.smishing.SmishingVerdict
import com.biofield.securitymanager.engine.smishing.UrlExtractor
import com.biofield.securitymanager.engine.smishing.UrlHeuristics
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SmishingTest {
    private val url = UrlHeuristics(TestAssets.urlHeuristics, TestAssets.brands)
    private val analyzer = SmishingAnalyzer(TestAssets.lexicon, TestAssets.urlHeuristics, TestAssets.brands)
    private val lexicon = LexiconMatcher(TestAssets.lexicon)

    private fun cues(u: String) = url.analyze(u).map { it.key }.toSet()

    @Test fun `levenshtein`() {
        assertEquals(0, Levenshtein.distance("abc", "abc"))
        assertEquals(1, Levenshtein.distance("onlinesbi", "onlinesbl"))
        assertEquals(3, Levenshtein.distance("kitten", "sitting"))
        assertEquals(4, Levenshtein.distance("", "abcd"))
    }

    @Test fun `url extraction`() {
        val urls = UrlExtractor.extract("Your KYC expires. Update at http://sbi-kyc-update.xyz/verify now, or see www.example.com. Thanks (report.pdf) e.g. 3.14")
        assertTrue(urls.contains("http://sbi-kyc-update.xyz/verify"))
        assertTrue(urls.contains("www.example.com"))
        assertFalse(urls.any { it.contains("report.pdf") })
        assertFalse(urls.any { it == "3.14" })
    }

    @Test fun `registrable domain and public suffix`() {
        assertEquals("y.gov.in", url.registrableDomain("x.y.gov.in"))
        assertEquals("onlinesbi.sbi", url.registrableDomain("retail.onlinesbi.sbi"))
        assertEquals("example.com", url.registrableDomain("a.b.c.example.com"))
        assertEquals("co.in", url.publicSuffix("hdfcbank.co.in"))
    }

    @Test fun `ip literal and punycode and apk`() {
        assertTrue("ipLiteralHost" in cues("http://192.168.1.4/login"))
        assertTrue("punycodeHost" in cues("http://xn--hdfcbnk-xyz.com/"))
        assertTrue("apkLink" in cues("https://files.example.top/RTO-Challan.apk"))
        assertTrue("suspiciousTld" in cues("https://files.example.top/RTO-Challan.apk"))
    }

    @Test fun `brand lookalike on registrable domain`() {
        // .sbi is a brand-owned TLD, so a look-alike must live under a public TLD to be a look-alike
        assertTrue("brandLookalike" in cues("https://onlinesbl.com/verify"))
        assertTrue("brandLookalike" in cues("http://hdfcbnak.com/kyc"))
        // official domains never flagged
        assertTrue(cues("https://onlinesbl.sbi/verify").none { it.startsWith("brand") })
        assertTrue(cues("https://retail.onlinesbi.sbi/").none { it.startsWith("brand") })
        assertTrue(cues("https://www.hdfcbank.com/").none { it.startsWith("brand") })
        assertTrue(cues("https://echallan.parivahan.gov.in/").none { it.startsWith("brand") || it == "suspiciousTld" })
    }

    @Test fun `brand keyword embedded in non official host`() {
        assertTrue("brandInHostNotOfficial" in cues("http://sbi-kyc-update.xyz/verify"))
        assertTrue("brandInHostNotOfficial" in cues("https://paytm-rewards.online/claim"))
    }

    @Test fun `shortener and safe domains`() {
        assertTrue("shortener" in cues("https://bit.ly/3xYz"))
        val clean = cues("https://www.google.com/search?q=hello")
        assertEquals(setOf("hasUrl"), clean)
    }

    @Test fun `classic kyc scam is likely scam`() {
        val r = analyzer.analyze("Dear customer your SBI YONO account will be blocked today. Update KYC immediately: http://sbi-kyc-update.xyz/verify")
        assertEquals(SmishingVerdict.LIKELY_SCAM, r.verdict)
        assertTrue(r.reasons.any { it.key == "lex:kyc" })
        assertTrue(r.reasons.any { it.key == "lex:block" })
        assertTrue(r.reasons.any { it.key == "url:brandInHostNotOfficial" })
    }

    @Test fun `hinglish e-challan apk lure is likely scam`() {
        val r = analyzer.analyze("Aapka e-challan pending hai, turant app download karo: https://parivahan-echallan.top/mParivahan.apk")
        assertEquals(SmishingVerdict.LIKELY_SCAM, r.verdict)
        assertTrue(r.reasons.any { it.key == "url:apkLink" })
    }

    @Test fun `devanagari lure is detected`() {
        val r = analyzer.analyze("आपका खाता ब्लॉक हो जाएगा। तुरंत केवाईसी करें और ओटीपी भेजें।")
        assertTrue(r.verdict != SmishingVerdict.NO_RED_FLAGS)
        assertTrue(r.reasons.any { it.key == "lex:block" })
        assertTrue(r.reasons.any { it.key == "lex:otp" })
    }

    @Test fun `genuine otp alert is not flagged`() {
        val r = analyzer.analyze("123456 is your OTP for txn of Rs.500 at Amazon. Do not share this OTP with anyone. -HDFC Bank")
        assertEquals(SmishingVerdict.NO_RED_FLAGS, r.verdict)
        assertTrue(r.reasons.any { it.key == "safe:do_not_share" })
    }

    @Test fun `plain message has no red flags`() {
        val r = analyzer.analyze("Hi, are we still meeting for lunch at 1 pm tomorrow?")
        assertEquals(SmishingVerdict.NO_RED_FLAGS, r.verdict)
        assertEquals(0, r.score)
    }

    @Test fun `sentence text without a space after the full stop is not a url`() {
        assertTrue(UrlExtractor.extract("Your KYC is due.Visit your branch with ID proof.Ignore if already done.").isEmpty())
        assertTrue(UrlExtractor.extract("A/c XX1234 debited by Rs.2500.00 on 12-Oct.Avl Bal Rs.500.Avl at 10:30.Not you? Call 1800 1234").isEmpty())
        assertTrue(UrlExtractor.extract("आपका खाता बंद हो जाएगा.update kyc turant.block hoga").isEmpty())
        // real bare domains still extract
        assertEquals(listOf("sbi-kyc.xyz"), UrlExtractor.extract("Update at sbi-kyc.xyz now"))
        assertEquals(listOf("bit.ly/3xYz"), UrlExtractor.extract("Click bit.ly/3xYz"))
        assertEquals(listOf("weird.bond/claim"), UrlExtractor.extract("Claim weird.bond/claim today"))
        assertEquals(listOf("Amazon.in"), UrlExtractor.extract("Shop on Amazon.in"))
    }

    @Test fun `genuine kyc reminder without a link is not flagged`() {
        val r = analyzer.analyze("Dear Customer, your KYC is due.Visit your branch with ID proof.Ignore if already done. -SBI")
        assertTrue(r.urls.isEmpty())
        assertEquals(SmishingVerdict.NO_RED_FLAGS, r.verdict)
    }

    @Test fun `genuine transaction alerts are not flagged`() {
        val samples = listOf(
            "Your OTP for SBI login is 482913. Do not share this OTP with anyone. -SBI",
            "Rs.2500.00 debited from A/c XX1234 on 12-10-26 to VPA shop@okaxis (UPI Ref 1234). Not you? Call 1800 1234 1234. -SBI",
            "Your a/c XX1234 is credited with Rs.5000.00 on 12-Oct.Avl Bal: Rs.10000.00. -ICICI Bank",
            "123456 is your OTP for txn of INR 999.00 at Amazon. Valid for 10 mins. Do not share with anyone. -HDFC Bank",
            "Your Jio recharge of Rs.299 is successful. Validity 28 days. Visit www.jio.com for details.",
        )
        for (s in samples) assertEquals(s, SmishingVerdict.NO_RED_FLAGS, analyzer.analyze(s).verdict)
    }

    @Test fun `legitimate indian bank and government domains raise no brand or tld cues`() {
        val hosts = listOf(
            "https://sbi.co.in/", "https://www.onlinesbi.sbi/", "https://retail.onlinesbi.sbi/retail/login.htm", "https://sbiepay.sbi/secure/Pay",
            "https://www.incometax.gov.in/iec/foportal/", "https://incometaxindiaefiling.gov.in/", "https://uidai.gov.in/", "https://myaadhaar.uidai.gov.in/",
            "https://www.npci.org.in/", "https://www.phonepe.com/", "https://www.icicilombard.com/", "https://www.kotaksecurities.com/",
            "https://echallan.parivahan.gov.in/", "https://www.cybercrime.gov.in/", "https://sancharsaathi.gov.in/sfc/", "https://www.airtel.com/",
        )
        for (h in hosts) assertEquals(h, setOf("hasUrl"), cues(h))
    }

    @Test fun `short brand labels need a close typo to count as look-alikes`() {
        // two edits on a 5-7 letter label match ordinary words: these are NOT look-alikes
        for (h in listOf("https://doodle.com/", "https://toggle.com/", "https://index.com/", "https://among.us/", "https://human.org/", "https://total.com/", "https://party.com/")) {
            assertTrue(h, "brandLookalike" !in cues(h))
        }
        // one edit still is
        assertTrue("brandLookalike" in cues("https://paytn.com/offer"))
        assertTrue("brandLookalike" in cues("https://kotakk.com/"))
        assertTrue("brandLookalike" in cues("http://amazom.in/claim"))
        // longer labels keep the configured two-edit budget
        assertTrue("brandLookalike" in cues("http://hdfcbnak.com/kyc"))
        assertTrue("brandLookalike" in cues("https://onlinesbl.com/verify"))
        assertEquals(1, url.maxLookalikeDistance("kotak"))
        assertEquals(1, url.maxLookalikeDistance("phonepe"))
        assertEquals(TestAssets.urlHeuristics.maxLookalikeDistance, url.maxLookalikeDistance("hdfcbank"))
    }

    @Test fun `lexicon caps hits per category`() {
        val hits = lexicon.match("urgent urgent immediately today last chance act now final notice")
        assertTrue(hits.count { it.category == "urgency" } <= 2)
    }

    @Test fun `lexicon matches whole words only`() {
        assertTrue(lexicon.match("Please call the RTO office").any { it.term == "rto" })
        assertFalse(lexicon.match("I love art of otpimism").any { it.term == "otp" })
    }
}

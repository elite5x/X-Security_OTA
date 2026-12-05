package org.xsecurity.scanner.definitions

import java.io.File
import org.junit.Test
import org.junit.Assert.assertTrue
import org.json.JSONObject
import org.xsecurity.scanner.clamav.ClamAvDatabaseParser
import org.xsecurity.scanner.clamav.ClamHashDatabaseParser
import org.xsecurity.scanner.yara.YaraRuleParser

/** Runs actual pinned client parsers; no downloaded rule content is executed. */
class ParserQualificationTest {
    @Test fun candidateHasNoParserLoss() {
        val root = File(requireNotNull(System.getenv("XSEC_CANDIDATE")))
        val report = JSONObject()
        val failures = mutableListOf<String>()
        fun gate(name: String, block: () -> Unit) {
            try { block() } catch (e: Exception) { failures += "$name: ${e.message}" }
        }
        gate("NDB") {
            val file = File(root, "signatures.ndb")
            require(file.length() in 1..(24L * 1024 * 1024))
            val db = ClamAvDatabaseParser().parse(file)
            val s = db.stats
            val lines = file.readLines().filter { it.isNotBlank() && !it.trim().startsWith("#") }
            val zeroOffsets = lines.count { it.split(':').getOrNull(2) == "0" }
            val duplicates = lines.size - lines.distinct().size
            report.put("NDB", JSONObject().put("loaded", s.loaded).put("skipped", s.skipped)
                .put("malformed", s.malformed).put("unsupported", s.unsupportedPattern)
                .put("targetTypesIgnored", s.targetTypesIgnored).put("symbolicOffsetsIgnored", s.symbolicOffsetsIgnored)
                .put("anchored", s.anchoredSignatures).put("zeroOffsetsBroadened", zeroOffsets)
                .put("duplicateLines", duplicates))
            if (db.size == 0 || s.isPartial || zeroOffsets > 0 || duplicates > 0)
                failures += "NDB loses or broadens upstream semantics"
        }
        gate("HSB") {
            val file = File(root, "hashes.hsb")
            require(file.length() in 1..(24L * 1024 * 1024))
            val db = ClamHashDatabaseParser().parse(file)
            val s = db.stats
            report.put("HSB", JSONObject().put("loaded", s.loaded).put("malformed", s.malformed)
                .put("duplicates", s.duplicates).put("unknownSize", s.unknownSize))
            if (db.size !in 1..200000 || s.malformed > 0 || s.duplicates > 0)
                failures += "HSB loss or duplicate entries"
        }
        gate("YARA") {
            val file = File(root, "rules.yar")
            val set = YaraRuleParser().parse(file)
            report.put("YARA", JSONObject().put("loaded", set.ruleCount).put("unparsable", set.unparsableRules)
                .put("unsupportedStrings", set.unsupportedStrings).put("approximateConditions", set.approximateConditions)
                .put("skipped", set.skippedRuleNames.size).put("denied", set.deniedRuleNames.size))
            if (set.ruleCount == 0 || set.isPartial) failures += "YARA parser loss"
            // Even zero loss counters cannot certify imports/private/global or complex
            // quantifier semantics. This report must never authorize publication alone.
        }
        report.put("failures", failures.joinToString("; "))
        report.put("publicationAuthorized", false)
        File(root.parentFile, "parser-qualification.json").writeText(report.toString(2))
        assertTrue(failures.joinToString("; "), failures.isEmpty())
    }
}

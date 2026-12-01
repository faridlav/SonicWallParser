using System.Text.RegularExpressions;
using SonicWallParser.Export;
using SonicWallParser.Parsing;
using SonicWallParser.Reporting;
using UglyToad.PdfPig;
using Xunit;

namespace SonicWallParser.Tests;

/// <summary>
/// A long table must stay readable when it runs over many pages: every page repeats the header row, and a single
/// row is never cut between two pages. The tests render a large synthetic rule base and read the text back.
/// Comments carry single-word markers (NOTE12, LONGSTART12, LONGEND12). A row is identified by the number in its first
/// column, found by position, because a narrow name column may break a name in two and a PDF reader does not keep the
/// words of neighbouring cells apart.
/// </summary>
public class PdfPaginationTests
{
    private static string Filler =>
        " keeps going so that this rule needs several lines in the comment column of the table, which is exactly the kind of row "
        + "that could be cut in half by a page break if the renderer allows it. ";

    private static string BuildPdf(int rules, int phase = 0)
    {
        var exp = SyntheticExp.V7()
            .Zone(0, "LAN", 1).Zone(1, "WAN", 0).Zone(2, "DMZ", 2)
            .Address(0, "Corp LAN", "192.0.2.0").Set("addrObjIp2_0", "255.255.255.0").Set("addrObjType_0", "4")
            .Address(1, "Web Server", "192.0.2.10")
            .Service(0, "HTTPS", 6, 443, 443)
            .Interface(0, "X0", "LAN").Interface(1, "X1", "WAN", "198.51.100.2");

        for (var i = 0; i < rules; i++)
        {
            var comment = i % 5 == phase ? $"LONGSTART{i}{Filler}LONGEND{i}" : $"NOTE{i}";
            exp.Rule(i, i % 2 == 0 ? "LAN" : "WAN", i % 3 == 0 ? "DMZ" : "WAN",
                srcNet: "Corp LAN", dstNet: "Web Server", dstSvc: "HTTPS",
                name: $"Rule {i}", comment: comment, hits: i % 4 == 0 ? 0 : 10 + i);
        }

        var config = TableExtractor.Extract(exp.Values);
        var path = Path.Combine(Path.GetTempPath(), $"pagination-{Guid.NewGuid():N}.pdf");
        PdfExporter.Generate(ReportSet.Create(config).Main(ReportTarget.Pdf), path);
        return path;
    }

    private sealed record Word(string Text, double Left);

    private static List<List<Word>> PageWords(string path)
    {
        using var doc = PdfDocument.Open(path);
        return doc.GetPages().Select(p => p.GetWords().Select(w => new Word(w.Text, w.BoundingBox.Left)).ToList()).ToList();
    }

    private static HashSet<string> Ids(List<Word> words, string marker)
        => words.Where(w => Regex.IsMatch(w.Text, $@"^{marker}\d+$")).Select(w => w.Text[marker.Length..]).ToHashSet();

    /// <summary>Numbers sitting in the first column of the rule table (left-aligned with the # header).</summary>
    private static HashSet<string> RowNumbers(List<Word> words)
    {
        var hash = words.FirstOrDefault(w => w.Text == "#");
        if (hash is null)
            return [];

        return words.Where(w => Regex.IsMatch(w.Text, @"^\d+$") && Math.Abs(w.Left - hash.Left) < 12).Select(w => w.Text).ToHashSet();
    }

    [Fact]
    public void LongRuleTable_RepeatsTheHeaderRowOnEveryPage()
    {
        var path = BuildPdf(300);
        try
        {
            var rulePages = PageWords(path).Where(w => Ids(w, "NOTE").Count + Ids(w, "LONGSTART").Count > 0).ToList();

            Assert.True(rulePages.Count > 5, "The fixture should run over many pages.");
            foreach (var words in rulePages)
            {
                Assert.Contains(words, w => w.Text == "#");
                Assert.Contains(words, w => w.Text == "Action");
                Assert.Contains(words, w => w.Text == "Comment");
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    // The tall rows sit on a different one of every five rules in each case, so that some page break is certain to
    // fall on a tall row. With a single layout the break may miss them and the test would prove nothing.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void LongRuleTable_NeverSplitsARowAcrossPages(int phase)
    {
        var path = BuildPdf(300, phase);
        try
        {
            var pages = PageWords(path);
            var longRows = 0;

            for (var n = 0; n < pages.Count; n++)
            {
                var starts = Ids(pages[n], "LONGSTART");
                var ends = Ids(pages[n], "LONGEND");
                var rows = RowNumbers(pages[n]);
                longRows += starts.Count;

                Assert.True(starts.SetEquals(ends), $"Page {n + 1}: a long comment starts or ends on a different page.");

                // Every comment must sit on the same page as the number of its own rule.
                foreach (var id in Ids(pages[n], "NOTE").Concat(starts))
                    Assert.True(rows.Contains(id), $"Page {n + 1}: the comment of rule {id} is separated from its row number.");
            }

            Assert.True(longRows > 0, "The fixture must include tall rows, otherwise this test proves nothing.");
        }
        finally
        {
            File.Delete(path);
        }
    }
    // A row taller than a whole page cannot be kept whole. The report must still be produced, with that one row
    // allowed to run over a page break, and the rows after it must still appear.
    [Fact]
    public void RowTallerThanAPage_StillRenders_AndLaterRowsSurvive()
    {
        var exp = SyntheticExp.V7()
            .Zone(0, "LAN", 1).Zone(1, "WAN", 0)
            .Address(0, "Corp LAN", "192.0.2.0").Service(0, "HTTPS", 6, 443, 443);
        exp.Rule(0, "LAN", "WAN", srcNet: "Corp LAN", dstNet: "Corp LAN", dstSvc: "HTTPS", name: "Huge",
            comment: "HUGESTART " + string.Join(" ", Enumerable.Repeat("filler", 6000)) + " HUGEEND", hits: 1);
        exp.Rule(1, "LAN", "WAN", srcNet: "Corp LAN", dstNet: "Corp LAN", dstSvc: "HTTPS", name: "After", comment: "AFTERROW", hits: 1);

        var path = Path.Combine(Path.GetTempPath(), $"huge-{Guid.NewGuid():N}.pdf");
        try
        {
            PdfExporter.Generate(ReportSet.Create(TableExtractor.Extract(exp.Values)).Main(ReportTarget.Pdf), path);

            var all = PageWords(path).SelectMany(w => w).Select(w => w.Text).ToList();
            Assert.Contains("HUGESTART", all);
            Assert.Contains("HUGEEND", all);
            Assert.Contains("AFTERROW", all);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

using System.Net;
using System.Text;
using Xunit;

namespace Tuteliq.Tests;

// =============================================================================
// The combined action of AnalyzeAsync: the strongest of the results (#1994). All values are invented.
// =============================================================================

public class AnalyzeActionTests
{
    private static MockHandler Answering(string bullying, string unsafeAction) => new(request =>
    {
        var action = request.RequestUri!.AbsolutePath.EndsWith("/bullying") ? bullying : unsafeAction;
        var json = $$"""
            {
              "is_bullying": true, "bullying_type": [], "unsafe": true, "categories": [], "confidence": 0.8,
              "severity": "medium", "rationale": "Invented.", "recommended_action": "{{action}}", "risk_score": 0.6
            }
            """;
        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    });

    [Theory]
    [InlineData("flag_for_review", "none", "flag_for_review")]
    [InlineData("none", "block", "block")]
    [InlineData("monitor", "flag_for_review", "flag_for_review")]
    [InlineData("supportive_outreach", "none", "supportive_outreach")]
    [InlineData("block", "immediate_intervention", "immediate_intervention")]
    [InlineData("flag_for_review", "block", "block")]
    [InlineData("monitor", "none", "monitor")]
    [InlineData("none", "none", "none")]
    // Another result asking for review is never routed to the support lane.
    [InlineData("supportive_outreach", "flag_for_review", "flag_for_review")]
    [InlineData("flag_for_review", "supportive_outreach", "flag_for_review")]
    // Spellings of older API versions.
    [InlineData("flag_for_moderator", "monitor", "flag_for_review")]
    [InlineData("no_action", "monitor", "monitor")]
    // An action this SDK does not know reaches a person.
    [InlineData("a_future_action", "monitor", "flag_for_review")]
    public async Task Answers_the_strongest_action(string bullying, string unsafeAction, string expected)
    {
        using var client = TestClient.Create(Answering(bullying, unsafeAction));

        var result = await client.AnalyzeAsync("An invented message.");

        Assert.Equal(expected, result.RecommendedAction);
    }
}

namespace Tuteliq;

/// <summary>
/// Combining recommended actions: the strongest of several results, as the API orders them.
/// </summary>
public static class RecommendedActions
{
    /// <summary>Weakest to strongest.</summary>
    private static readonly Dictionary<string, int> Rank = new()
    {
        ["none"] = 0,
        ["monitor"] = 1,
        ["flag_for_review"] = 2,
        ["block"] = 3,
        ["immediate_intervention"] = 4,
        // Returned in place of flag_for_review for a disclosure of a harm happening now, only to a caller that
        // asked for supportive outreach: a person should still respond, with support rather than enforcement.
        ["supportive_outreach"] = 2,
    };

    /// <summary>
    /// Spellings older API versions used for the same rungs. The SDK and the API are released separately, so a
    /// current SDK can talk to an older deployment; mapping these keeps a review from being silently downgraded.
    /// </summary>
    private static readonly Dictionary<string, string> Legacy = new()
    {
        ["no_action"] = "none",
        ["flag_for_moderator"] = "flag_for_review",
    };

    /// <summary>
    /// The strongest of the given actions. Absent values are skipped and older spellings mapped; an action this
    /// SDK does not know counts as <c>flag_for_review</c>, so a verdict from a newer API reaches a person.
    /// </summary>
    public static string Strongest(IEnumerable<string?> actions)
    {
        var best = "none";
        foreach (var raw in actions)
        {
            if (raw is null) continue;
            var action = Rank.ContainsKey(raw) ? raw : Legacy.GetValueOrDefault(raw, "flag_for_review");
            // On a tie with supportive_outreach, flag_for_review wins: another result asking for review must not
            // be routed to the support lane.
            if (Rank[action] > Rank[best] || (Rank[action] == Rank[best] && action == "flag_for_review"))
                best = action;
        }
        return best;
    }
}

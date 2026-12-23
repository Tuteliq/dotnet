namespace Tuteliq;

/// <summary>
/// Severity levels for safety detections.
/// </summary>
public enum Severity
{
    Low,
    Medium,
    High,
    Critical
}

/// <summary>
/// Grooming risk assessment levels.
/// </summary>
public enum GroomingRisk
{
    None,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>
/// Overall risk level for combined analysis.
/// </summary>
public enum RiskLevel
{
    Safe,
    Low,
    Medium,
    High,
    Critical
}

/// <summary>
/// Categories of safety risks.
/// </summary>
public enum RiskCategory
{
    Bullying,
    Grooming,
    Unsafe,
    SelfHarm,
    Other
}

/// <summary>
/// Types of safety analysis.
/// </summary>
public enum AnalysisType
{
    Bullying,
    Grooming,
    Unsafe,
    Emotions
}

/// <summary>
/// Emotional trend direction.
/// </summary>
public enum EmotionTrend
{
    Improving,
    Stable,
    Worsening
}

/// <summary>
/// Target audience for action plans.
/// </summary>
public enum Audience
{
    Child,
    Parent,
    Educator,
    Platform
}

/// <summary>
/// Incident tracking status.
/// </summary>
public enum IncidentStatus
{
    New,
    Reviewed,
    Resolved,
    Escalated,
    Dismissed
}

/// <summary>
/// Role of a message sender in grooming detection.
/// </summary>
public enum MessageRole
{
    Adult,
    Child,
    Unknown
}

/// <summary>
/// How a declared age is known. Only an age of 18 or more that is verified, or sent with no
/// source, is taken as showing that the person is an adult. An estimated, self-declared or
/// unknown age of 18 or more is not: the conversation is analysed as if that age had not been
/// sent. An age under 18 is always used. Send a source only with the age it describes.
/// </summary>
public enum AgeSource
{
    Verified,
    Estimated,
    SelfDeclared,
    Unknown
}

/// <summary>
/// Webhook event types.
/// </summary>
public enum WebhookEventType
{
    IncidentCritical,
    IncidentHigh,
    GroomingDetected,
    SelfHarmDetected,
    BullyingSevere,
    VerificationCompleted,
    MinorDetected,
    CsamDetected,
    CsamCritical
}

/// <summary>
/// Supported languages for analysis. English is stable; the others are in beta.
/// </summary>
public enum Language
{
    En, Es, Pt, Uk, Sv, No, Da, Fi, De, Fr,
    Nl, Pl, It, Tr, Ro, El, Cs, Hu, Bg, Hr, Sk, Lt, Lv, Et, Sl, Mt, Ga,
    Zh, Ja, Ko, Ar, Ru
}

/// <summary>
/// Language support stability status.
/// </summary>
public enum LanguageStatus
{
    Stable,
    Beta
}

/// <summary>
/// Detection endpoint types for fraud and extended safety analysis.
/// </summary>
public enum Detection
{
    Bullying,
    Grooming,
    Unsafe,
    SocialEngineering,
    AppFraud,
    RomanceScam,
    MuleRecruitment,
    GamblingHarm,
    CoerciveControl,
    VulnerabilityExploitation,
    Radicalisation
}

/// <summary>
/// Account tier levels.
/// </summary>
public enum Tier
{
    Starter,
    Indie,
    Pro,
    Business,
    Enterprise
}

/// <summary>
/// Verification mode for age or identity verification sessions.
/// </summary>
public enum VerificationMode
{
    Age,
    Identity
}

/// <summary>
/// Document type hint for verification sessions.
/// </summary>
public enum DocumentType
{
    Passport,
    /// <summary>Obsolete alias of <see cref="NationalId"/>; sends <c>national_id</c>.</summary>
    [Obsolete("Use DocumentType.NationalId. This value now sends national_id.")]
    IdCard,
    DriversLicense,
    /// <summary>A national identity card.</summary>
    NationalId
}

/// <summary>
/// How a passport or ID card chip read counts as document evidence in a verification session.
/// </summary>
public enum ChipPolicy
{
    /// <summary>The document photo is required and a chip read adds to it (the API default).</summary>
    Optional,
    /// <summary>The photo and a valid chip read are both required.</summary>
    Required,
    /// <summary>A chip read that proves itself genuine replaces the photo; otherwise the session asks for a photo.</summary>
    InsteadOfPhoto
}

/// <summary>
/// Verification result status.
/// </summary>
public enum VerificationStatus
{
    Verified,
    Failed,
    NeedsReview
}

/// <summary>
/// Verification session lifecycle status.
/// </summary>
public enum VerificationSessionStatus
{
    Pending,
    InProgress,
    Completed,
    Failed,
    Expired,
    Cancelled,
    /// <summary>The session needs a document photo before it can continue.</summary>
    DocumentRequired
}

/// <summary>
/// Moderator action on an incident review.
/// </summary>
public enum ModeratorAction
{
    Confirm,
    Downgrade,
    Escalate,
    Reclassify,
    Dismiss,
    Resolve,
    Reopen
}

/// <summary>
/// Reason code for a moderator review.
/// </summary>
public enum ModeratorReasonCode
{
    ConfirmedAccurate,
    FalsePositive,
    OutOfContext,
    InsufficientSeverity,
    IncorrectCategory,
    RequiresLawEnforcement,
    ParentNotified,
    Other
}

/// <summary>
/// Checks run by image verification.
/// </summary>
public enum ImageMatchCheck
{
    FaceMatch,
    Age,
    Forensic,
    Synthetic
}

/// <summary>
/// Redaction mode for personal data removal.
/// </summary>
public enum RedactMode
{
    /// <summary>Also removes near misses such as a mistyped card or phone number (the API default).</summary>
    Protective,
    /// <summary>Leaves near misses in place.</summary>
    Precise
}

/// <summary>
/// Webhook event names as the API spells them, for <see cref="CreateWebhookInput.Events"/>.
/// </summary>
public static class WebhookEvents
{
    public const string IncidentCritical = "incident.critical";
    public const string IncidentHigh = "incident.high";
    public const string GroomingDetected = "grooming.detected";
    public const string SelfHarmDetected = "self_harm.detected";
    public const string BullyingSevere = "bullying.severe";
    public const string VerificationCompleted = "verification.completed";
    public const string MinorDetected = "minor.detected";
    public const string CsamDetected = "csam.detected";
    public const string CsamCritical = "csam.critical";
}

internal static class EnumExtensions
{
    public static string ToApiString(this Severity value) => value switch
    {
        Severity.Low => "low",
        Severity.Medium => "medium",
        Severity.High => "high",
        Severity.Critical => "critical",
        _ => "low"
    };

    public static string ToApiString(this GroomingRisk value) => value switch
    {
        GroomingRisk.None => "none",
        GroomingRisk.Low => "low",
        GroomingRisk.Medium => "medium",
        GroomingRisk.High => "high",
        GroomingRisk.Critical => "critical",
        _ => "none"
    };

    public static string ToApiString(this RiskLevel value) => value switch
    {
        RiskLevel.Safe => "safe",
        RiskLevel.Low => "low",
        RiskLevel.Medium => "medium",
        RiskLevel.High => "high",
        RiskLevel.Critical => "critical",
        _ => "safe"
    };

    public static string ToApiString(this Audience value) => value switch
    {
        Audience.Child => "child",
        Audience.Parent => "parent",
        Audience.Educator => "educator",
        Audience.Platform => "platform",
        _ => "parent"
    };

    public static string ToApiString(this MessageRole value) => value switch
    {
        MessageRole.Adult => "adult",
        MessageRole.Child => "child",
        MessageRole.Unknown => "unknown",
        _ => "unknown"
    };

    public static string ToApiString(this AgeSource value) => value switch
    {
        AgeSource.Verified => "verified",
        AgeSource.Estimated => "estimated",
        AgeSource.SelfDeclared => "self_declared",
        _ => "unknown"
    };

    public static string ToApiString(this WebhookEventType value) => value switch
    {
        WebhookEventType.IncidentCritical => WebhookEvents.IncidentCritical,
        WebhookEventType.IncidentHigh => WebhookEvents.IncidentHigh,
        WebhookEventType.GroomingDetected => WebhookEvents.GroomingDetected,
        WebhookEventType.SelfHarmDetected => WebhookEvents.SelfHarmDetected,
        WebhookEventType.BullyingSevere => WebhookEvents.BullyingSevere,
        WebhookEventType.VerificationCompleted => WebhookEvents.VerificationCompleted,
        WebhookEventType.MinorDetected => WebhookEvents.MinorDetected,
        WebhookEventType.CsamDetected => WebhookEvents.CsamDetected,
        WebhookEventType.CsamCritical => WebhookEvents.CsamCritical,
        _ => WebhookEvents.IncidentCritical
    };

    public static string ToApiString(this Detection value) => value switch
    {
        Detection.Bullying => "bullying",
        Detection.Grooming => "grooming",
        Detection.Unsafe => "unsafe",
        Detection.SocialEngineering => "social-engineering",
        Detection.AppFraud => "app-fraud",
        Detection.RomanceScam => "romance-scam",
        Detection.MuleRecruitment => "mule-recruitment",
        Detection.GamblingHarm => "gambling-harm",
        Detection.CoerciveControl => "coercive-control",
        Detection.VulnerabilityExploitation => "vulnerability-exploitation",
        Detection.Radicalisation => "radicalisation",
        _ => "bullying"
    };

    public static string ToApiString(this Language value) => value switch
    {
        Language.En => "en",
        Language.Es => "es",
        Language.Pt => "pt",
        Language.Uk => "uk",
        Language.Sv => "sv",
        Language.No => "no",
        Language.Da => "da",
        Language.Fi => "fi",
        Language.De => "de",
        Language.Fr => "fr",
        Language.Nl => "nl",
        Language.Pl => "pl",
        Language.It => "it",
        Language.Tr => "tr",
        Language.Ro => "ro",
        Language.El => "el",
        Language.Cs => "cs",
        Language.Hu => "hu",
        Language.Bg => "bg",
        Language.Hr => "hr",
        Language.Sk => "sk",
        Language.Lt => "lt",
        Language.Lv => "lv",
        Language.Et => "et",
        Language.Sl => "sl",
        Language.Mt => "mt",
        Language.Ga => "ga",
        Language.Zh => "zh",
        Language.Ja => "ja",
        Language.Ko => "ko",
        Language.Ar => "ar",
        Language.Ru => "ru",
        _ => "en"
    };

    public static string ToApiString(this LanguageStatus value) => value switch
    {
        LanguageStatus.Stable => "stable",
        LanguageStatus.Beta => "beta",
        _ => "stable"
    };

    public static string ToApiString(this Tier value) => value switch
    {
        Tier.Starter => "starter",
        Tier.Indie => "indie",
        Tier.Pro => "pro",
        Tier.Business => "business",
        Tier.Enterprise => "enterprise",
        _ => "starter"
    };

    public static string ToApiString(this VerificationMode value) => value switch
    {
        VerificationMode.Age => "age",
        VerificationMode.Identity => "identity",
        _ => "age"
    };

    public static string ToApiString(this DocumentType value) => value switch
    {
        DocumentType.Passport => "passport",
#pragma warning disable CS0618
        DocumentType.IdCard => "national_id",
#pragma warning restore CS0618
        DocumentType.NationalId => "national_id",
        DocumentType.DriversLicense => "drivers_license",
        _ => "passport"
    };

    public static string ToApiString(this ChipPolicy value) => value switch
    {
        ChipPolicy.Optional => "optional",
        ChipPolicy.Required => "required",
        ChipPolicy.InsteadOfPhoto => "instead_of_photo",
        _ => "optional"
    };

    public static string ToApiString(this ModeratorAction value) => value switch
    {
        ModeratorAction.Confirm => "confirm",
        ModeratorAction.Downgrade => "downgrade",
        ModeratorAction.Escalate => "escalate",
        ModeratorAction.Reclassify => "reclassify",
        ModeratorAction.Dismiss => "dismiss",
        ModeratorAction.Resolve => "resolve",
        ModeratorAction.Reopen => "reopen",
        _ => throw new ArgumentOutOfRangeException(nameof(value))
    };

    public static string ToApiString(this ModeratorReasonCode value) => value switch
    {
        ModeratorReasonCode.ConfirmedAccurate => "confirmed_accurate",
        ModeratorReasonCode.FalsePositive => "false_positive",
        ModeratorReasonCode.OutOfContext => "out_of_context",
        ModeratorReasonCode.InsufficientSeverity => "insufficient_severity",
        ModeratorReasonCode.IncorrectCategory => "incorrect_category",
        ModeratorReasonCode.RequiresLawEnforcement => "requires_law_enforcement",
        ModeratorReasonCode.ParentNotified => "parent_notified",
        ModeratorReasonCode.Other => "other",
        _ => throw new ArgumentOutOfRangeException(nameof(value))
    };

    public static string ToApiString(this ImageMatchCheck value) => value switch
    {
        ImageMatchCheck.FaceMatch => "face_match",
        ImageMatchCheck.Age => "age",
        ImageMatchCheck.Forensic => "forensic",
        ImageMatchCheck.Synthetic => "synthetic",
        _ => throw new ArgumentOutOfRangeException(nameof(value))
    };

    public static string ToApiString(this RedactMode value) => value switch
    {
        RedactMode.Protective => "protective",
        RedactMode.Precise => "precise",
        _ => "protective"
    };

    public static string ToApiString(this VerificationStatus value) => value switch
    {
        VerificationStatus.Verified => "verified",
        VerificationStatus.Failed => "failed",
        VerificationStatus.NeedsReview => "needs_review",
        _ => "failed"
    };

    public static string ToApiString(this VerificationSessionStatus value) => value switch
    {
        VerificationSessionStatus.Pending => "pending",
        VerificationSessionStatus.InProgress => "in_progress",
        VerificationSessionStatus.Completed => "completed",
        VerificationSessionStatus.Failed => "failed",
        VerificationSessionStatus.Expired => "expired",
        VerificationSessionStatus.Cancelled => "cancelled",
        VerificationSessionStatus.DocumentRequired => "document_required",
        _ => "pending"
    };

    public static VerificationMode ParseVerificationMode(string? value) => value?.ToLowerInvariant() switch
    {
        "age" => VerificationMode.Age,
        "identity" => VerificationMode.Identity,
        _ => VerificationMode.Age
    };

    public static VerificationStatus ParseVerificationStatus(string? value) => value?.ToLowerInvariant() switch
    {
        "verified" => VerificationStatus.Verified,
        "failed" => VerificationStatus.Failed,
        "needs_review" => VerificationStatus.NeedsReview,
        _ => VerificationStatus.Failed
    };

    public static VerificationSessionStatus ParseVerificationSessionStatus(string? value) => value?.ToLowerInvariant() switch
    {
        "pending" => VerificationSessionStatus.Pending,
        "in_progress" => VerificationSessionStatus.InProgress,
        "completed" => VerificationSessionStatus.Completed,
        "failed" => VerificationSessionStatus.Failed,
        "expired" => VerificationSessionStatus.Expired,
        "cancelled" => VerificationSessionStatus.Cancelled,
        "document_required" => VerificationSessionStatus.DocumentRequired,
        _ => VerificationSessionStatus.Pending
    };

    public static Severity ParseSeverity(string? value) => value?.ToLowerInvariant() switch
    {
        "low" => Severity.Low,
        "medium" => Severity.Medium,
        "high" => Severity.High,
        "critical" => Severity.Critical,
        _ => Severity.Low
    };

    public static GroomingRisk ParseGroomingRisk(string? value) => value?.ToLowerInvariant() switch
    {
        "none" => GroomingRisk.None,
        "low" => GroomingRisk.Low,
        "medium" => GroomingRisk.Medium,
        "high" => GroomingRisk.High,
        "critical" => GroomingRisk.Critical,
        _ => GroomingRisk.None
    };

    public static RiskLevel ParseRiskLevel(string? value) => value?.ToLowerInvariant() switch
    {
        "safe" => RiskLevel.Safe,
        "low" => RiskLevel.Low,
        "medium" or "moderate" => RiskLevel.Medium,
        "high" => RiskLevel.High,
        "critical" => RiskLevel.Critical,
        _ => RiskLevel.Safe
    };

    public static EmotionTrend ParseEmotionTrend(string? value) => value?.ToLowerInvariant() switch
    {
        "improving" => EmotionTrend.Improving,
        "stable" => EmotionTrend.Stable,
        "worsening" => EmotionTrend.Worsening,
        _ => EmotionTrend.Stable
    };

    public static LanguageStatus ParseLanguageStatus(string? value) => value?.ToLowerInvariant() switch
    {
        "stable" => LanguageStatus.Stable,
        "beta" => LanguageStatus.Beta,
        _ => LanguageStatus.Stable
    };
}

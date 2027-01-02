using System.Globalization;
using System.Text;

namespace Arcwarden.Core;

internal enum SearchClausePresence { Optional, Required, Prohibited }

internal sealed record SearchPatternPart(string Literal, bool IsWildcard);

internal sealed record SearchQueryClause(
    SearchClausePresence Presence,
    int? FieldIndex,
    string Term,
    bool HasWildcards,
    bool IsWildcardOnly,
    SearchPatternPart[] PatternParts,
    int EditDistance,
    double Boost);

internal sealed class VaultSearchEngine
{
    internal static readonly string[] FieldNames =
    [
        "shortid", "name", "subtitle", "notes", "login.username",
        "fields_joined", "attachments_joined", "organizationid",
        "login.uris", "fields", "attachments",
    ];

    private static readonly double[] FieldBoosts =
    [
        100.0, 10.0, 5.0, 1.0, 1.0,
        1.0, 1.0, 1.0,
        2.0, 1.0, 1.0,
    ];

    private static readonly Dictionary<string, int> FieldMap = BuildFieldMap();

    private readonly FieldIndex[] _fields;
    private readonly int _docCount;

    private sealed class FieldIndex
    {
        public readonly Dictionary<string, List<(int Doc, int Frequency)>> Postings = new(StringComparer.Ordinal);
        public readonly int[] DocLengths;
        public double AverageLength;

        public FieldIndex(int docCount) => DocLengths = new int[docCount];
    }

    internal sealed class Builder
    {
        private readonly List<int> _positions = [];
        private readonly Dictionary<string, List<(int Doc, int Frequency)>>[] _postings;
        private readonly List<int>[] _docLengths;

        public Builder(int initialCapacity = 32)
        {
            _postings = new Dictionary<string, List<(int Doc, int Frequency)>>[FieldNames.Length];
            _docLengths = new List<int>[FieldNames.Length];
            for (var i = 0; i < FieldNames.Length; i++)
            {
                _postings[i] = new Dictionary<string, List<(int Doc, int Frequency)>>(StringComparer.Ordinal);
                _docLengths[i] = new List<int>(initialCapacity);
            }
        }

        public void AddDocument(int position, string shortId, string name, string subtitle, string notes,
            string username, string fieldsJoined, string attachmentsJoined, string organizationId,
            string[] uris, string[] fields, string[] attachments)
        {
            var docIndex = _positions.Count;
            _positions.Add(position);

            IndexTextField(0, docIndex, shortId);
            IndexTextField(1, docIndex, name);
            IndexTextField(2, docIndex, subtitle);
            IndexTextField(3, docIndex, notes);
            IndexTextField(4, docIndex, username);
            IndexTextField(5, docIndex, fieldsJoined);
            IndexTextField(6, docIndex, attachmentsJoined);
            IndexTextField(7, docIndex, organizationId);

            IndexListField(8, docIndex, uris);
            IndexListField(9, docIndex, fields);
            IndexListField(10, docIndex, attachments);
        }

        private void IndexTextField(int fieldIndex, int docIndex, string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                _docLengths[fieldIndex].Add(0);
                return;
            }

            var normalized = NormalizeAccents(value).ToLowerInvariant();
            Dictionary<string, int>? counts = null;
            var total = 0;
            var start = -1;

            for (var i = 0; i <= normalized.Length; i++)
            {
                var isSep = i == normalized.Length || char.IsWhiteSpace(normalized[i]) || normalized[i] == '-';
                if (!isSep)
                {
                    if (start < 0) start = i;
                }
                else if (start >= 0)
                {
                    var token = normalized[start..i];
                    counts ??= new Dictionary<string, int>(StringComparer.Ordinal);
                    counts[token] = counts.GetValueOrDefault(token) + 1;
                    total++;
                    start = -1;
                }
            }

            _docLengths[fieldIndex].Add(total);
            if (counts is null) return;
            var postings = _postings[fieldIndex];
            foreach (var (token, freq) in counts)
            {
                if (!postings.TryGetValue(token, out var list))
                    postings[token] = list = [];
                list.Add((docIndex, freq));
            }
        }

        private void IndexListField(int fieldIndex, int docIndex, string[]? values)
        {
            if (values is not { Length: > 0 })
            {
                _docLengths[fieldIndex].Add(0);
                return;
            }

            Dictionary<string, int>? counts = null;
            var total = 0;
            foreach (var raw in values)
            {
                if (string.IsNullOrEmpty(raw)) continue;
                var token = NormalizeAccents(raw).ToLowerInvariant();
                if (token.Length == 0) continue;
                counts ??= new Dictionary<string, int>(StringComparer.Ordinal);
                counts[token] = counts.GetValueOrDefault(token) + 1;
                total++;
            }

            _docLengths[fieldIndex].Add(total);
            if (counts is null) return;
            var postings = _postings[fieldIndex];
            foreach (var (token, freq) in counts)
            {
                if (!postings.TryGetValue(token, out var list))
                    postings[token] = list = [];
                list.Add((docIndex, freq));
            }
        }

        public VaultSearchEngine Build()
        {
            var docCount = _positions.Count;
            var fields = new FieldIndex[FieldNames.Length];
            for (var i = 0; i < FieldNames.Length; i++)
            {
                var fi = new FieldIndex(docCount);
                foreach (var (term, list) in _postings[i])
                    fi.Postings[term] = list;
                long sum = 0;
                for (var d = 0; d < docCount; d++)
                {
                    var len = _docLengths[i][d];
                    fi.DocLengths[d] = len;
                    sum += len;
                }
                fi.AverageLength = docCount > 0 && sum > 0 ? (double)sum / docCount : 1.0;
                fields[i] = fi;
            }
            return new VaultSearchEngine(fields, _positions.ToArray());
        }
    }

    private readonly int[] _positions;

    private VaultSearchEngine(FieldIndex[] fields, int[] positions)
    {
        _fields = fields;
        _positions = positions;
        _docCount = positions.Length;
    }

    public static string NormalizeAccents(string value)
    {
        if (string.IsNullOrEmpty(value)) return value;
        var clean = SanitizeSurrogates(value);
        string decomposed;
        try { decomposed = clean.Normalize(NormalizationForm.FormD); }
        catch (ArgumentException) { decomposed = clean; }
        var builder = new StringBuilder(decomposed.Length);
        foreach (var ch in decomposed)
        {
            if (ch is < '\u0300' or > '\u036F')
                builder.Append(ch);
        }
        return builder.ToString();
    }

    private static string SanitizeSurrogates(string value)
    {
        StringBuilder? clean = null;
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    clean?.Append(ch).Append(value[i + 1]);
                    i++;
                }
                else
                {
                    clean ??= new StringBuilder(value, 0, i, value.Length);
                }
            }
            else if (char.IsLowSurrogate(ch))
            {
                clean ??= new StringBuilder(value, 0, i, value.Length);
            }
            else
            {
                clean?.Append(ch);
            }
        }
        return clean is null ? value : clean.ToString();
    }

    public static SearchQueryClause[]? ParseQuery(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return null;
        var normalized = NormalizeAccents(input).ToLowerInvariant();
        var rawClauses = SplitClauses(normalized);
        if (rawClauses.Count == 0) return null;

        var parsed = new List<SearchQueryClause>(rawClauses.Count);
        foreach (var raw in rawClauses)
        {
            var clause = ParseClause(raw);
            if (clause is null) return null;
            parsed.Add(clause);
        }
        return parsed.ToArray();
    }

    private static List<string> SplitClauses(string text)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        var escaped = false;
        foreach (var ch in text)
        {
            if (escaped)
            {
                current.Append('\\').Append(ch);
                escaped = false;
                continue;
            }
            if (ch == '\\')
            {
                escaped = true;
                continue;
            }
            if (char.IsWhiteSpace(ch))
            {
                if (current.Length > 0)
                {
                    result.Add(current.ToString());
                    current.Clear();
                }
            }
            else
            {
                current.Append(ch);
            }
        }
        if (escaped) current.Append('\\');
        if (current.Length > 0) result.Add(current.ToString());
        return result;
    }

    private static SearchQueryClause? ParseClause(string raw)
    {
        if (raw.Length == 0) return null;
        var pos = 0;
        var presence = SearchClausePresence.Optional;
        if (raw[pos] == '+') { presence = SearchClausePresence.Required; pos++; }
        else if (raw[pos] == '-') { presence = SearchClausePresence.Prohibited; pos++; }
        if (pos >= raw.Length) return null;

        // Check for unescaped field separator ':'
        int? fieldIndex = null;
        var colonIndex = FindUnescapedChar(raw, ':', pos);
        if (colonIndex >= 0)
        {
            var fieldToken = Unescape(raw[pos..colonIndex]);
            if (!FieldMap.TryGetValue(fieldToken, out var resolved)) return null;
            fieldIndex = resolved;
            pos = colonIndex + 1;
            if (pos >= raw.Length) return null;
        }

        // Parse trailing modifiers (^boost and ~editDistance) in either order.
        var body = raw[pos..];
        var boost = 1.0;
        var editDistance = 0;
        var hasBoost = false;
        var hasFuzzy = false;

        while (true)
        {
            var lastCaret = FindLastUnescapedChar(body, '^');
            var lastTilde = FindLastUnescapedChar(body, '~');
            var marker = Math.Max(lastCaret, lastTilde);
            if (marker < 0) break;

            var modifierChar = body[marker];
            var modifierArg = body[(marker + 1)..];
            if (modifierArg.Length == 0) return null;

            if (modifierChar == '^')
            {
                if (hasBoost) return null;
                if (!double.TryParse(modifierArg, NumberStyles.Float, CultureInfo.InvariantCulture, out boost)
                    || !double.IsFinite(boost) || boost <= 0)
                    return null;
                hasBoost = true;
            }
            else
            {
                if (hasFuzzy) return null;
                if (!int.TryParse(modifierArg, NumberStyles.None, CultureInfo.InvariantCulture, out editDistance)
                    || editDistance is < 0 or > 3)
                    return null;
                hasFuzzy = true;
            }
            body = body[..marker];
        }

        if (body.Length == 0) return null;

        // Build unescaped term and wildcard pattern parts.
        var termBuilder = new StringBuilder(body.Length);
        var parts = new List<SearchPatternPart>();
        var literal = new StringBuilder();
        var hasWildcards = false;

        for (var i = 0; i < body.Length; i++)
        {
            if (body[i] == '\\' && i + 1 < body.Length)
            {
                var ch = body[++i];
                termBuilder.Append(ch);
                literal.Append(ch);
                continue;
            }
            if (body[i] == '*')
            {
                hasWildcards = true;
                if (literal.Length > 0)
                {
                    parts.Add(new(literal.ToString(), IsWildcard: false));
                    literal.Clear();
                }
                if (parts.Count == 0 || !parts[^1].IsWildcard)
                    parts.Add(new("*", IsWildcard: true));
                termBuilder.Append('*');
                continue;
            }
            termBuilder.Append(body[i]);
            literal.Append(body[i]);
        }
        if (literal.Length > 0)
            parts.Add(new(literal.ToString(), IsWildcard: false));

        if (termBuilder.Length == 0) return null;
        var isWildcardOnly = hasWildcards && parts.All(p => p.IsWildcard);
        return new SearchQueryClause(presence, fieldIndex, termBuilder.ToString(), hasWildcards,
            isWildcardOnly, parts.ToArray(), editDistance, boost);
    }

    public List<(int Position, double Score)> Search(SearchQueryClause[] clauses, CancellationToken cancellation)
    {
        if (_docCount == 0 || clauses.Length == 0) return [];

        var hasRequired = false;
        var hasOptional = false;
        foreach (var clause in clauses)
        {
            if (clause.Presence == SearchClausePresence.Required) hasRequired = true;
            else if (clause.Presence == SearchClausePresence.Optional) hasOptional = true;
        }

        Dictionary<int, double> scores;
        if (!hasRequired && !hasOptional)
        {
            // Pure-exclusion query: start with every document in display order at equal baseline score.
            scores = new Dictionary<int, double>(_docCount);
            for (var d = 0; d < _docCount; d++) scores[d] = 1.0;
        }
        else
        {
            scores = [];
            var firstRequired = true;
            foreach (var clause in clauses)
            {
                if (clause.Presence != SearchClausePresence.Required) continue;
                var clauseHits = EvaluateClause(clause, cancellation);
                if (firstRequired)
                {
                    scores = clauseHits;
                    firstRequired = false;
                }
                else
                {
                    var next = new Dictionary<int, double>(Math.Min(scores.Count, clauseHits.Count));
                    foreach (var (doc, existingScore) in scores)
                    {
                        if (clauseHits.TryGetValue(doc, out var added))
                            next[doc] = existingScore + added;
                    }
                    scores = next;
                }
                if (scores.Count == 0) return [];
            }

            foreach (var clause in clauses)
            {
                if (clause.Presence != SearchClausePresence.Optional) continue;
                var clauseHits = EvaluateClause(clause, cancellation);
                if (hasRequired)
                {
                    foreach (var (doc, added) in clauseHits)
                    {
                        if (scores.TryGetValue(doc, out var existingScore))
                            scores[doc] = existingScore + added;
                    }
                }
                else
                {
                    foreach (var (doc, added) in clauseHits)
                        scores[doc] = scores.GetValueOrDefault(doc) + added;
                }
            }
        }

        foreach (var clause in clauses)
        {
            if (clause.Presence != SearchClausePresence.Prohibited || scores.Count == 0) continue;
            var excluded = EvaluateClause(clause, cancellation);
            foreach (var doc in excluded.Keys)
                scores.Remove(doc);
        }

        var results = new List<(int Position, double Score)>(scores.Count);
        foreach (var (doc, score) in scores)
            results.Add((_positions[doc], score));
        results.Sort(static (left, right) =>
        {
            var cmp = right.Score.CompareTo(left.Score);
            return cmp != 0 ? cmp : left.Position.CompareTo(right.Position);
        });
        return results;
    }

    private Dictionary<int, double> EvaluateClause(SearchQueryClause clause, CancellationToken cancellation)
    {
        var hits = new Dictionary<int, double>();
        var firstField = clause.FieldIndex ?? 0;
        var lastField = clause.FieldIndex ?? (_fields.Length - 1);

        for (var f = firstField; f <= lastField; f++)
        {
            cancellation.ThrowIfCancellationRequested();
            var field = _fields[f];
            var fieldWeight = FieldBoosts[f] * clause.Boost;

            if (clause.IsWildcardOnly)
            {
                for (var d = 0; d < _docCount; d++)
                {
                    if (field.DocLengths[d] > 0)
                        hits[d] = hits.GetValueOrDefault(d) + fieldWeight;
                }
                continue;
            }

            if (!clause.HasWildcards && clause.EditDistance == 0)
            {
                if (field.Postings.TryGetValue(clause.Term, out var list))
                    AccumulatePostings(hits, list, field, fieldWeight, distancePenalty: 1.0);
                continue;
            }

            var scanned = 0;
            foreach (var (indexedTerm, list) in field.Postings)
            {
                if ((++scanned & 255) == 0) cancellation.ThrowIfCancellationRequested();

                if (clause.HasWildcards)
                {
                    if (MatchesWildcard(indexedTerm, clause.PatternParts))
                        AccumulatePostings(hits, list, field, fieldWeight, distancePenalty: 1.0);
                }
                else
                {
                    var dist = BoundedEditDistance(clause.Term, indexedTerm, clause.EditDistance);
                    if (dist <= clause.EditDistance)
                        AccumulatePostings(hits, list, field, fieldWeight, distancePenalty: 1.0 / (1.0 + dist));
                }
            }
        }
        return hits;
    }

    private void AccumulatePostings(Dictionary<int, double> hits, List<(int Doc, int Frequency)> postings,
        FieldIndex field, double weight, double distancePenalty)
    {
        var df = postings.Count;
        var idf = Math.Log(1.0 + (_docCount - df + 0.5) / (df + 0.5));
        const double k1 = 1.2;
        const double b = 0.75;
        var avgLen = field.AverageLength;

        foreach (var (doc, tf) in postings)
        {
            var dl = field.DocLengths[doc];
            var tfNorm = (tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * (dl / avgLen)));
            hits[doc] = hits.GetValueOrDefault(doc) + (idf * tfNorm * weight * distancePenalty);
        }
    }

    private static bool MatchesWildcard(string text, SearchPatternPart[] parts)
    {
        var textPos = 0;
        var lastLiteralIndex = parts.Length - 1;
        while (lastLiteralIndex >= 0 && parts[lastLiteralIndex].IsWildcard) lastLiteralIndex--;
        if (lastLiteralIndex < 0) return true;

        var mustMatchStart = !parts[0].IsWildcard;
        var mustMatchEnd = !parts[^1].IsWildcard;

        for (var i = 0; i < parts.Length; i++)
        {
            var part = parts[i];
            if (part.IsWildcard) continue;
            var lit = part.Literal;

            if (i == 0 && mustMatchStart)
            {
                if (!text.AsSpan().StartsWith(lit, StringComparison.Ordinal)) return false;
                textPos = lit.Length;
                if (i == lastLiteralIndex && mustMatchEnd) return text.Length == lit.Length;
                continue;
            }

            if (i == lastLiteralIndex && mustMatchEnd)
            {
                return textPos <= text.Length - lit.Length
                    && text.AsSpan(text.Length - lit.Length).Equals(lit, StringComparison.Ordinal);
            }

            var found = text.IndexOf(lit, textPos, StringComparison.Ordinal);
            if (found < 0) return false;
            textPos = found + lit.Length;
        }
        return true;
    }

    // Optimal String Alignment (Damerau-Levenshtein) bounded by maxDistance (<= 3) using stackalloc only.
    private static int BoundedEditDistance(string source, string target, int maxDistance)
    {
        var m = source.Length;
        var n = target.Length;
        if (Math.Abs(m - n) > maxDistance) return maxDistance + 1;
        if (m == 0) return n;
        if (n == 0) return m;
        if (n > 256) return maxDistance + 1;

        Span<int> prevPrev = stackalloc int[n + 1];
        Span<int> prev = stackalloc int[n + 1];
        Span<int> curr = stackalloc int[n + 1];
        for (var j = 0; j <= n; j++) prev[j] = j;

        for (var i = 1; i <= m; i++)
        {
            curr[0] = i;
            var rowMin = i;
            for (var j = 1; j <= n; j++)
            {
                var cost = source[i - 1] == target[j - 1] ? 0 : 1;
                var val = Math.Min(Math.Min(prev[j] + 1, curr[j - 1] + 1), prev[j - 1] + cost);
                if (i > 1 && j > 1 && source[i - 1] == target[j - 2] && source[i - 2] == target[j - 1])
                    val = Math.Min(val, prevPrev[j - 2] + 1);
                curr[j] = val;
                if (val < rowMin) rowMin = val;
            }
            if (rowMin > maxDistance) return maxDistance + 1;
            prev.CopyTo(prevPrev);
            curr.CopyTo(prev);
        }
        return prev[n];
    }

    private static int FindUnescapedChar(string text, char target, int start)
    {
        for (var i = start; i < text.Length; i++)
        {
            if (text[i] == '\\') { i++; continue; }
            if (text[i] == target) return i;
        }
        return -1;
    }

    private static int FindLastUnescapedChar(string text, char target)
    {
        var last = -1;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\') { i++; continue; }
            if (text[i] == target) last = i;
        }
        return last;
    }

    private static string Unescape(string text)
    {
        if (text.IndexOf('\\') < 0) return text;
        var builder = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length) i++;
            builder.Append(text[i]);
        }
        return builder.ToString();
    }

    private static Dictionary<string, int> BuildFieldMap()
    {
        var map = new Dictionary<string, int>(FieldNames.Length, StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < FieldNames.Length; i++) map[FieldNames[i]] = i;
        return map;
    }
}

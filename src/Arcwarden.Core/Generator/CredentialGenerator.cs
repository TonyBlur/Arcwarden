using System.Security.Cryptography;

namespace Arcwarden.Core;

internal static class CredentialGenerator
{
    private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
    private const string Numbers = "0123456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{}:,.?";
    private const string Similar = "Il1O0o|";

    internal static string Password(GeneratorOptions options)
    {
        var length = options.PasswordLength;
        if (length is < GeneratorOptions.MinimumPasswordLength or > GeneratorOptions.MaximumPasswordLength)
            throw new VaultInputException();

        string Allowed(string group) => options.AvoidSimilar
            ? string.Concat(group.Where(character => !Similar.Contains(character))) : group;
        var groups = new[]
        {
            (options.Uppercase, Uppercase, 1), (options.Lowercase, Lowercase, 1),
            (options.Digits, Numbers, options.MinimumDigits), (options.Symbols, Symbols, options.MinimumSymbols),
        }.Where(group => group.Item1).Select(group => (Alphabet: Allowed(group.Item2), Minimum: group.Item3)).ToArray();
        if (groups.Length == 0 || groups.Sum(group => (long)group.Minimum) > length) throw new VaultInputException();

        var result = new char[length];
        var offset = 0;
        foreach (var group in groups)
            for (var count = 0; count < group.Minimum; count++)
                result[offset++] = group.Alphabet[RandomNumberGenerator.GetInt32(group.Alphabet.Length)];
        var alphabet = string.Concat(groups.Select(group => group.Alphabet));
        while (offset < length) result[offset++] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        for (var index = length - 1; index > 0; index--)
        {
            var other = RandomNumberGenerator.GetInt32(index + 1);
            (result[index], result[other]) = (result[other], result[index]);
        }
        return new string(result);
    }

    internal static string Passphrase(IReadOnlyList<string> wordList, GeneratorOptions options, string separator)
    {
        if (options.WordCount is < GeneratorOptions.MinimumWordCount or > GeneratorOptions.MaximumWordCount)
            throw new VaultInputException();
        var words = new string[options.WordCount];
        for (var index = 0; index < words.Length; index++)
            words[index] = RandomWord(wordList, options.CapitalizeWords);
        if (options.IncludePhraseNumber)
            words[RandomNumberGenerator.GetInt32(words.Length)] += RandomNumberGenerator.GetInt32(10);
        return string.Join(separator, words);
    }

    internal static string RandomWord(IReadOnlyList<string> wordList, bool capitalize)
    {
        if (wordList.Count != 7776) throw new InvalidDataException();
        var word = wordList[RandomNumberGenerator.GetInt32(wordList.Count)];
        return capitalize ? char.ToUpperInvariant(word[0]) + word[1..] : word;
    }
}

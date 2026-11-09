using Bytewarden.Core;

namespace Bytewarden;

// Keep only the selected path and metadata. File content is not copied to disk
// or uploaded until the user saves the project.
internal sealed record StagedAttachment(Guid Id, string Path, string Name, long Length, DateTime Modified)
{
    public static StagedAttachment FromPath(string path)
    {
        var file = new FileInfo(System.IO.Path.GetFullPath(path));
        if (!file.Exists || file.Name.Length is 0 or > 255 || file.Length is <= 0 || file.Length > VaultSession.MaximumAttachmentBytes)
            throw new VaultInputException();
        return new(Guid.NewGuid(), file.FullName, file.Name, file.Length, file.LastWriteTimeUtc);
    }

    public void Validate()
    {
        var file = new FileInfo(Path);
        if (!file.Exists || file.Length != Length || file.LastWriteTimeUtc != Modified) throw new VaultInputException();
    }
}

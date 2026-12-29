using NASManager.Services;
using Microsoft.AspNetCore.Mvc;

namespace NASManager.Pages;

public sealed class AddUserModel(ILogger<AddUserModel> logger, IPrivilegedClient client, SambaService samba,
    PortalSettings settings) : AdminPageModel(logger, client, samba, settings)
{
    // When a private root is configured, the helper also creates the user's private share with fixed defaults
    // (directory 0700, files 0640, directories 0750).
    public bool CreatesPrivateShare => PortalSettings.PrivateRoot.Length > 0;

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ValidatePassword())
        {
            ClearPasswords();
            return Page();
        }
        object payload = CreatesPrivateShare
            ? new
            {
                user = TargetUser,
                password = Password,
                privateShare = new { directoryMode = "0700", createMask = "0640", directoryMask = "0750" }
            }
            : new { user = TargetUser, password = Password };
        return await Execute("add-user", payload, TargetUser);
    }
}

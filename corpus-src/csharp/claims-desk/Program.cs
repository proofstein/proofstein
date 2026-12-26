using System.Text;
using ClaimsDesk;
using ClaimsDesk.Crypto;
using ClaimsDesk.Crypto.Windows;
using ClaimsDesk.Desk;
using ClaimsDesk.Storage;

if (args.Contains("--help"))
{
    HelpText.Print();
    return 0;
}

var position = Array.IndexOf(args, "--config");
var settings = Settings.Load(position >= 0 ? args[position + 1] : "config/claims-desk.json");

var documentKey = Access.NewKey();
var store = DocumentStore.Open(settings.Store, documentKey);
var document = Encoding.UTF8.GetBytes("claim=2026-118 object=roof cause=storm estimate=8400");
var reference = Fingerprints.Of(document);
var stored = store.Put(reference, document);

using var identity = DeskIdentity.Generate();
var decision = Encoding.UTF8.GetBytes($"{reference} approved");

Console.WriteLine(
    $"claims-desk ready store={settings.Store} cipher={settings.DocumentCipher} fingerprint={reference[..12]} "
    + $"stored={stored}B decision={DecisionSigner.Sign(decision).Length}B letter={DecisionSigner.SignLetter(decision).Length}B "
    + $"export={identity.SignExport(decision).Length}B seal={ArchiveSeal.Seal(decision).Length}B "
    + $"offer={ReinsurerLink.Offer().Length}B bundle={AssessorBundle.Pack(documentKey, document).Length}B "
    + $"password={Access.HashPassword("correct horse").Length}B callback={Access.CallbackCode():D6} "
    + $"letterhead=\"{Letters.Opening("claims-north")}\"");

if (OperatingSystem.IsWindows())
{
    Console.WriteLine($"machine keys: {MachineKeys.SignInventory(decision).Length}B {MachineKeys.BranchOffer().Length}B");
}

return 0;

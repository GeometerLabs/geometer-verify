// Labelled corpus C# fixture exercising System.Security.Cryptography primitives.
using System.Security.Cryptography;

public class Sample
{
    public void Run()
    {
        using var rsa = new RSACryptoServiceProvider();
        using var ecdsa = ECDsa.Create();
        using var md5 = MD5.Create();
        using var sha1 = SHA1.Create();
    }
}

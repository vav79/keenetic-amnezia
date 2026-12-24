using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace DomSet
{
public sealed class Guard
{
    public byte[] Salt, Proof;
    public int Fail;
    public long Until;
    public static byte[] Hash(string pin, byte[] salt)
    {
        using (var k = new Rfc2898DeriveBytes(pin, salt, 300000, HashAlgorithmName.SHA256)) return k.GetBytes(32);
    }
    public static bool Valid(string s)
    {
        return s.Length == 5 && s.All(c => c >= '0' && c <= '9');
    }
    public static Guard New(string pin)
    {
        var salt = new byte[32];
        using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(salt);
        return new Guard { Salt = salt, Proof = Hash(pin, salt) };
    }
    public bool Verify(string pin)
    {
        if (Until > DateTime.UtcNow.Ticks)
            return false;
        byte[] typed = Hash(pin, Salt);
        int diff = 0;
        if (Proof.Length != 32)
            throw new IOException();
        for (int i = 0; i < 32; i++)
            diff |= typed[i] ^ Proof[i];
        if (diff == 0)
        {
            Fail = 0;
            Until = 0;
            return true;
        }
        Fail = Math.Min(20, Fail + 1);
        if (Fail >= 5)
            Until = DateTime.UtcNow.AddSeconds(Math.Min(3600, 30 * Math.Pow(2, Fail - 5))).Ticks;
        return false;
    }
}
}

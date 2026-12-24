using System;
using System.Linq;
using DomSet;
static class Check
{
    static void Assert(bool value)
    {
        if (!value)
            throw new Exception();
    }
    public static void Main()
    {
        Assert(Guard.Valid("01234") && !Guard.Valid("1234") && !Guard.Valid("012345") && !Guard.Valid("１2345"));
        var lock1 = Guard.New("01234");
        var lock2 = Guard.New("01234");
        Assert(!lock1.Proof.SequenceEqual(lock2.Proof));
        for (int i = 1; i <= 5; i++)
            Assert(!lock1.Verify("12345") && lock1.Fail == i);
        Assert(lock1.Until > DateTime.UtcNow.Ticks && !lock1.Verify("01234"));
        lock1.Until = 0;
        Assert(lock1.Verify("01234") && lock1.Fail == 0);
        Console.WriteLine("OK · C# PIN / retries");
    }
}

namespace Genbox.FastHash.Tests;

public class UInt128ExtensionsTests
{
    [Theory]
    [InlineData(0UL, 0UL)]
    [InlineData(0x0123456789ABCDEFUL, 0xFEDCBA9876543210UL)]
    [InlineData(ulong.MaxValue, 1UL)]
    [InlineData(1UL, ulong.MaxValue)]
    public void GetLowAndGetHigh_ReturnWords(ulong high, ulong low)
    {
        UInt128 value = new UInt128(high, low);

        Assert.Equal(low, value.GetLow());
        Assert.Equal(high, value.GetHigh());
    }

    [Fact]
    public void GetLowAndGetHigh_MatchProperties()
    {
        UInt128 value = new UInt128(0xDEADBEEFCAFEBABEUL, 0x0011223344556677UL);

        Assert.Equal(value.Low, value.GetLow());
        Assert.Equal(value.High, value.GetHigh());
    }
}
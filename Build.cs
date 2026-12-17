#!/usr/bin/env dotnet
// The Builder actions of this repository. Run "dotnet Build.cs -- --help" for the actions and options.
// global.json pins Genbox.Sdk.Build, the SDK that references Builder.
#:sdk Genbox.Sdk.Build

return BuilderHost.Run(args, new BuildSettings
{
    PackagePolicy = new PackagePolicy
    {
        RequireSymbols = true,
        ValidationRules = [.. PackagePolicy.DefaultValidationRules, "Symbols"],
        Packages = [new Package("Genbox.FastHash")]
    },
    Actions =
    [
        new Test("Src/FastHash.Tests/FastHash.Tests.csproj"),
        new Pack("Src/FastHash/FastHash.csproj"),
        new Benchmark("Src/FastHash.Benchmarks/FastHash.Benchmarks.csproj"),
        new Build("FastHash.slnx")
    ]
});
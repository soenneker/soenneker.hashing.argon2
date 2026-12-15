using AwesomeAssertions;
using Soenneker.Tests.HostedUnit;
using System.Threading.Tasks;
using System;
using System.Threading;

namespace Soenneker.Hashing.Argon2.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public class Argon2HashingUtilTests : HostedUnitTest
{
    public Argon2HashingUtilTests(Host host) : base(host)
    {
    }

    [Test]
    public async ValueTask Hash_ShouldGenerateValidHash(CancellationToken cancellationToken)
    {
        // Arrange
        const string password = "SecurePassword123";

        // Act
        string hash = await Argon2HashingUtil.Hash(password);

        // Assert
        hash.Should().NotBeNullOrEmpty("a hash should be generated");
        hash.Should().NotBe(password, "the hash should not match the plain text password");
    }

    [Test]
    public async ValueTask Verify_ShouldReturnTrueForValidPassword(CancellationToken cancellationToken)
    {
        // Arrange
        const string password = "SecurePassword123";
        string hash = await Argon2HashingUtil.Hash(password);

        // Act
        bool isValid = await Argon2HashingUtil.Verify(password, hash);

        // Assert
        isValid.Should().BeTrue("the password matches the hash");
    }

    [Test]
    public async ValueTask Verify_ShouldReturnFalseForInvalidPassword(CancellationToken cancellationToken)
    {
        // Arrange
        const string password = "SecurePassword123";
        string hash = await Argon2HashingUtil.Hash(password);

        // Act
        bool isValid = await Argon2HashingUtil.Verify("WrongPassword", hash);

        // Assert
        isValid.Should().BeFalse("the password does not match the hash");
    }

    [Test]
    public async ValueTask Verify_ShouldReturnFalseForTamperedHash(CancellationToken cancellationToken)
    {
        // Arrange
        var password = "SecurePassword123";
        string hash = await Argon2HashingUtil.Hash(password);

        // Tamper the hash
        char[] hashChars = hash.ToCharArray();
        hashChars[hashChars.Length - 1] = hashChars[hashChars.Length - 1] == 'A' ? 'B' : 'A'; // Modify the last character
        var tamperedHash = new string(hashChars);

        // Act
        bool isValid = await Argon2HashingUtil.Verify(password, tamperedHash);

        // Assert
        isValid.Should().BeFalse("a tampered hash should not validate");
    }

    [Test]
    public async ValueTask Hash_ShouldThrowExceptionForNullPassword(CancellationToken cancellationToken)
    {
        // Arrange
        string password = null!;

        // Act
        Func<Task> act = async () => await Argon2HashingUtil.Hash(password);

        // Assert
        await act.Should().ThrowAsync<ArgumentException>("a null password is invalid");
    }

    [Test]
    public async ValueTask Verify_ShouldThrowExceptionForNullPassword(CancellationToken cancellationToken)
    {
        // Arrange
        string hash = await Argon2HashingUtil.Hash("SecurePassword123");
        string nullPassword = null!;

        // Act
        bool result = await Argon2HashingUtil.Verify(nullPassword, hash);
        result.Should().BeFalse();

    }

    [Test]
    public async ValueTask Verify_ShouldReturnFalseForShortValidBase64Hash(CancellationToken cancellationToken)
    {
        // Arrange
        var password = "SecurePassword123";
        var shortValidBase64Hash = "aGVsbG8="; // "hello" in Base64, too short to be a valid hash

        // Act
        bool isValid = await Argon2HashingUtil.Verify(password, shortValidBase64Hash);

        // Assert
        isValid.Should().BeFalse("a Base64 string shorter than expected should not validate as a hash");
    }

    [Test]
    public async ValueTask Verify_ShouldNotThrowForBase64(CancellationToken cancellationToken)
    {
        // Arrange
        var password = "SecurePassword123";
        var invalidBase64Hash = "!!invalid-base64!!"; // Invalid Base64 string

        // Act
        Func<Task> act = async () => await Argon2HashingUtil.Verify(password, invalidBase64Hash);

        // Assert
        await act.Should().NotThrowAsync();
    }

    [Test]
    public async ValueTask Verify_ShouldRejectMalformedWorkFactor(CancellationToken cancellationToken)
    {
        const string phc = "$argon2id$v=19$m=not-a-number,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA==$aGFzaGhhc2hoYXNoaGFzaGhhc2g=";

        bool result = await Argon2HashingUtil.Verify("password", phc);

        result.Should().BeFalse();
    }

    [Test]
    public async ValueTask Verify_ShouldRejectExcessiveMemoryBeforeHashing(CancellationToken cancellationToken)
    {
        const string phc = "$argon2id$v=19$m=2147483647,t=3,p=2$c2FsdHNhbHRzYWx0c2FsdA==$aGFzaGhhc2hoYXNoaGFzaGhhc2g=";

        bool result = await Argon2HashingUtil.Verify("password", phc);

        result.Should().BeFalse();
    }
}

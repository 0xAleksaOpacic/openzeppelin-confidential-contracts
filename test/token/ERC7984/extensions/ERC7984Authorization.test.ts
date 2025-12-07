import { FhevmType } from '@fhevm/hardhat-plugin';
import { getDomain } from '@openzeppelin/contracts/test/helpers/eip712';
import { expect } from 'chai';
import { ethers, fhevm } from 'hardhat';

const name = 'ConfidentialFungibleToken';
const symbol = 'CFT';
const uri = 'https://example.com/metadata';

// EIP-712 type definitions
const ConfidentialTransferWithAuthorization = [
  { name: 'from', type: 'address' },
  { name: 'to', type: 'address' },
  { name: 'value', type: 'uint64' },
  { name: 'validAfter', type: 'uint256' },
  { name: 'validBefore', type: 'uint256' },
  { name: 'nonce', type: 'bytes32' },
];

const ConfidentialReceiveWithAuthorization = ConfidentialTransferWithAuthorization;

const CancelAuthorization = [
  { name: 'authorizer', type: 'address' },
  { name: 'nonce', type: 'bytes32' },
];

const ConfidentialTransferWithAuthorizationEncrypted = [
  { name: 'from', type: 'address' },
  { name: 'to', type: 'address' },
  { name: 'encryptedAmountCommitment', type: 'bytes32' },
  { name: 'validAfter', type: 'uint256' },
  { name: 'validBefore', type: 'uint256' },
  { name: 'nonce', type: 'bytes32' },
];

describe('ERC7984Authorization', function () {
  beforeEach(async function () {
    const accounts = await ethers.getSigners();
    const [holder, recipient, facilitator] = accounts;

    const token = await ethers.deployContract('ERC7984AuthorizationMock', [name, symbol, uri]);

    this.holder = holder;
    this.recipient = recipient;
    this.facilitator = facilitator;
    this.token = token;
    this.domain = await getDomain(token);

    // Mint 1000 tokens to holder
    await token['$_mint(address,uint64)'](holder.address, 1000);
  });

  describe('confidentialTransferWithAuthorization', function () {
    it('transfers with valid signature and facilitator can decrypt result', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;
      const validAfter = now - 1;
      const validBefore = now + 3600;
      const value = 400n;

      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          { from: this.holder.address, to: this.recipient.address, value, validAfter, validBefore, nonce },
        )
        .then(ethers.Signature.from);

      const tx = await this.token
        .connect(this.facilitator)
        .confidentialTransferWithAuthorization(
          this.holder.address,
          this.recipient.address,
          value,
          validAfter,
          validBefore,
          nonce,
          v,
          r,
          s,
        );

      // Verify event
      await expect(tx).to.emit(this.token, 'AuthorizationUsed').withArgs(this.holder.address, ethers.hexlify(nonce));

      // Get transferred handle from ConfidentialTransfer event (second event, AuthorizationUsed is first)
      const logs = (await tx.wait()).logs.filter((log: any) => log.address === this.token.target);
      const transferEvent = logs.find((log: any) => log.args?.length === 3); // ConfidentialTransfer has 3 args
      const transferredHandle = transferEvent.args[2];

      // Facilitator can decrypt
      await expect(
        fhevm.userDecryptEuint(FhevmType.euint64, transferredHandle, this.token.target, this.facilitator),
      ).to.eventually.equal(400);

      // Recipient balance updated
      const recipientBalance = await this.token.confidentialBalanceOf(this.recipient.address);
      await expect(
        fhevm.userDecryptEuint(FhevmType.euint64, recipientBalance, this.token.target, this.recipient),
      ).to.eventually.equal(400);
    });

    it('reverts with invalid signature', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;

      // Sign with recipient but try to transfer from holder
      const { v, r, s } = await this.recipient
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialTransferWithAuthorization(
            this.holder.address,
            this.recipient.address,
            100n,
            now - 1,
            now + 3600,
            nonce,
            v,
            r,
            s,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationInvalidSignature');
    });

    it('reverts with used nonce', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;

      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      // First use succeeds
      await this.token
        .connect(this.facilitator)
        .confidentialTransferWithAuthorization(
          this.holder.address,
          this.recipient.address,
          100n,
          now - 1,
          now + 3600,
          nonce,
          v,
          r,
          s,
        );

      // Second use fails
      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialTransferWithAuthorization(
            this.holder.address,
            this.recipient.address,
            100n,
            now - 1,
            now + 3600,
            nonce,
            v,
            r,
            s,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationAlreadyUsed');
    });

    it('reverts outside time bounds', async function () {
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;

      // Test validAfter in future
      const futureNonce = ethers.randomBytes(32);
      const {
        v: v1,
        r: r1,
        s: s1,
      } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now + 3600, // in future
            validBefore: now + 7200,
            nonce: futureNonce,
          },
        )
        .then(ethers.Signature.from);

      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialTransferWithAuthorization(
            this.holder.address,
            this.recipient.address,
            100n,
            now + 3600,
            now + 7200,
            futureNonce,
            v1,
            r1,
            s1,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationNotYetValid');

      // Test validBefore in past
      const pastNonce = ethers.randomBytes(32);
      const {
        v: v2,
        r: r2,
        s: s2,
      } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now - 7200,
            validBefore: now - 3600, // in past
            nonce: pastNonce,
          },
        )
        .then(ethers.Signature.from);

      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialTransferWithAuthorization(
            this.holder.address,
            this.recipient.address,
            100n,
            now - 7200,
            now - 3600,
            pastNonce,
            v2,
            r2,
            s2,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationExpired');
    });

    it('transfers 0 with insufficient balance (no revert)', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;
      const value = 2000n; // More than holder has (1000)

      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      const tx = await this.token
        .connect(this.facilitator)
        .confidentialTransferWithAuthorization(
          this.holder.address,
          this.recipient.address,
          value,
          now - 1,
          now + 3600,
          nonce,
          v,
          r,
          s,
        );

      // Get transferred handle - should be 0
      const logs = (await tx.wait()).logs.filter((log: any) => log.address === this.token.target);
      const transferEvent = logs.find((log: any) => log.args?.length === 3); // ConfidentialTransfer has 3 args
      const transferredHandle = transferEvent.args[2];

      await expect(
        fhevm.userDecryptEuint(FhevmType.euint64, transferredHandle, this.token.target, this.facilitator),
      ).to.eventually.equal(0);

      // Holder balance unchanged
      const holderBalance = await this.token.confidentialBalanceOf(this.holder.address);
      await expect(
        fhevm.userDecryptEuint(FhevmType.euint64, holderBalance, this.token.target, this.holder),
      ).to.eventually.equal(1000);
    });
  });

  describe('confidentialReceiveWithAuthorization', function () {
    it('works when called by recipient, fails when called by others', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;
      const value = 200n;

      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialReceiveWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      // Facilitator cannot call (to != msg.sender)
      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialReceiveWithAuthorization(
            this.holder.address,
            this.recipient.address,
            value,
            now - 1,
            now + 3600,
            nonce,
            v,
            r,
            s,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationCallerNotPayee');

      // Recipient can call
      await expect(
        this.token
          .connect(this.recipient)
          .confidentialReceiveWithAuthorization(
            this.holder.address,
            this.recipient.address,
            value,
            now - 1,
            now + 3600,
            nonce,
            v,
            r,
            s,
          ),
      ).to.emit(this.token, 'AuthorizationUsed');
    });
  });

  describe('cancelAuthorization', function () {
    it('cancels and prevents future use', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;

      // Sign cancel
      const {
        v: cancelV,
        r: cancelR,
        s: cancelS,
      } = await this.holder
        .signTypedData(this.domain, { CancelAuthorization }, { authorizer: this.holder.address, nonce })
        .then(ethers.Signature.from);

      // Cancel
      await expect(this.token.cancelAuthorization(this.holder.address, nonce, cancelV, cancelR, cancelS))
        .to.emit(this.token, 'AuthorizationCanceled')
        .withArgs(this.holder.address, ethers.hexlify(nonce));

      // Verify state
      expect(await this.token.authorizationState(this.holder.address, nonce)).to.be.true;

      // Try to use canceled nonce
      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      await expect(
        this.token
          .connect(this.facilitator)
          .confidentialTransferWithAuthorization(
            this.holder.address,
            this.recipient.address,
            100n,
            now - 1,
            now + 3600,
            nonce,
            v,
            r,
            s,
          ),
      ).to.be.revertedWithCustomError(this.token, 'ERC7984AuthorizationAlreadyUsed');
    });
  });

  describe('confidentialTransferWithAuthorizationEncrypted', function () {
    it('works with valid encrypted amount and commitment', async function () {
      const nonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;
      const value = 300n;

      // Create encrypted input - must use facilitator address since they submit the tx
      const encryptedInput = await fhevm
        .createEncryptedInput(this.token.target, this.facilitator.address)
        .add64(Number(value))
        .encrypt();

      // Calculate commitment
      const commitment = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ['bytes32', 'bytes'],
          [encryptedInput.handles[0], encryptedInput.inputProof],
        ),
      );

      // Sign with commitment (holder signs the authorization)
      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorizationEncrypted },
          {
            from: this.holder.address,
            to: this.recipient.address,
            encryptedAmountCommitment: commitment,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce,
          },
        )
        .then(ethers.Signature.from);

      const tx = await this.token
        .connect(this.facilitator)
        .confidentialTransferWithAuthorizationEncrypted(
          this.holder.address,
          this.recipient.address,
          encryptedInput.handles[0],
          encryptedInput.inputProof,
          now - 1,
          now + 3600,
          nonce,
          v,
          r,
          s,
        );

      await expect(tx).to.emit(this.token, 'AuthorizationUsed');

      // Facilitator can decrypt result
      const logs = (await tx.wait()).logs.filter((log: any) => log.address === this.token.target);
      const transferEvent = logs.find((log: any) => log.args?.length === 3);
      const transferredHandle = transferEvent.args[2];

      await expect(
        fhevm.userDecryptEuint(FhevmType.euint64, transferredHandle, this.token.target, this.facilitator),
      ).to.eventually.equal(300);
    });
  });

  describe('authorizationState', function () {
    it('returns correct state for unused, used, and canceled nonces', async function () {
      const unusedNonce = ethers.randomBytes(32);
      const usedNonce = ethers.randomBytes(32);
      const canceledNonce = ethers.randomBytes(32);
      const now = (await ethers.provider.getBlock('latest'))!.timestamp;

      // Unused
      expect(await this.token.authorizationState(this.holder.address, unusedNonce)).to.be.false;

      // Use one
      const { v, r, s } = await this.holder
        .signTypedData(
          this.domain,
          { ConfidentialTransferWithAuthorization },
          {
            from: this.holder.address,
            to: this.recipient.address,
            value: 100n,
            validAfter: now - 1,
            validBefore: now + 3600,
            nonce: usedNonce,
          },
        )
        .then(ethers.Signature.from);

      await this.token
        .connect(this.facilitator)
        .confidentialTransferWithAuthorization(
          this.holder.address,
          this.recipient.address,
          100n,
          now - 1,
          now + 3600,
          usedNonce,
          v,
          r,
          s,
        );

      expect(await this.token.authorizationState(this.holder.address, usedNonce)).to.be.true;

      // Cancel one
      const {
        v: cv,
        r: cr,
        s: cs,
      } = await this.holder
        .signTypedData(this.domain, { CancelAuthorization }, { authorizer: this.holder.address, nonce: canceledNonce })
        .then(ethers.Signature.from);

      await this.token.cancelAuthorization(this.holder.address, canceledNonce, cv, cr, cs);

      expect(await this.token.authorizationState(this.holder.address, canceledNonce)).to.be.true;
    });
  });
});

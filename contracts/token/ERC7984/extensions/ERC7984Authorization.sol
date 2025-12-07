// SPDX-License-Identifier: MIT
// OpenZeppelin Confidential Contracts (token/ERC7984/extensions/ERC7984Authorization.sol)
pragma solidity ^0.8.27;

import {FHE, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ERC7984} from "./../ERC7984.sol";

/**
 * @dev Extension of {ERC7984} that adds support for gasless transfers through
 * signed authorizations (ERC-3009 style).
 *
 * This enables users to sign transfer authorizations off-chain with a plaintext
 * amount, which is then encrypted on-chain during execution. A facilitator can
 * submit the transaction on behalf of the user, paying the gas.
 *
 * Key differences from ERC-3009:
 * - `value` is `uint64` (plaintext) that gets encrypted on-chain via FHE
 * - Returns `euint64 transferred` (encrypted) which may be less than requested if balance insufficient
 * - Facilitator receives permission to decrypt the result for verification
 */
abstract contract ERC7984Authorization is ERC7984, EIP712 {
    // keccak256("ConfidentialTransferWithAuthorization(address from,address to,uint64 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)")
    bytes32 public constant CONFIDENTIAL_TRANSFER_WITH_AUTHORIZATION_TYPEHASH =
        0xbd13b7449b74f228669128ac12ef189787a51b416446d5e3cf9039123fbfbd83;

    // keccak256("ConfidentialReceiveWithAuthorization(address from,address to,uint64 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)")
    bytes32 public constant CONFIDENTIAL_RECEIVE_WITH_AUTHORIZATION_TYPEHASH =
        0xff67d53e3ed6a47d1745fc410690872b92cffec6dfb44d44bf657a1ff8f151a2;

    // keccak256("CancelAuthorization(address authorizer,bytes32 nonce)")
    bytes32 public constant CANCEL_AUTHORIZATION_TYPEHASH =
        0x158b0a9edf7a828aad02f63cd515c68ef2f50ba807396f6d12842833a1597429;

    // keccak256("ConfidentialTransferWithAuthorizationEncrypted(address from,address to,bytes32 encryptedAmountCommitment,uint256 validAfter,uint256 validBefore,bytes32 nonce)")
    bytes32 public constant CONFIDENTIAL_TRANSFER_WITH_AUTHORIZATION_ENCRYPTED_TYPEHASH =
        0xc19be927337b536f59ab64281ac316e14487a93de972582b411210dad7bf97ed;

    // keccak256("ConfidentialReceiveWithAuthorizationEncrypted(address from,address to,bytes32 encryptedAmountCommitment,uint256 validAfter,uint256 validBefore,bytes32 nonce)")
    bytes32 public constant CONFIDENTIAL_RECEIVE_WITH_AUTHORIZATION_ENCRYPTED_TYPEHASH =
        0x29231b6e91c6a28266c400512704be88d30285276cc16fb4a3153890acdc8ec3;

    /// @dev authorizer address => nonce => state (true = used / false = unused)
    mapping(address authorizer => mapping(bytes32 nonce => bool used)) private _authorizationStates;

    /// @dev Emitted when an authorization is used.
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    /// @dev Emitted when an authorization is canceled.
    event AuthorizationCanceled(address indexed authorizer, bytes32 indexed nonce);

    /// @dev The signature is invalid.
    error ERC7984AuthorizationInvalidSignature(address signer, address from);

    /// @dev The authorization has already been used or canceled.
    error ERC7984AuthorizationAlreadyUsed(address authorizer, bytes32 nonce);

    /// @dev The authorization is not yet valid.
    error ERC7984AuthorizationNotYetValid(uint256 validAfter);

    /// @dev The authorization has expired.
    error ERC7984AuthorizationExpired(uint256 validBefore);

    /// @dev The caller is not the payee (for receiveWithAuthorization).
    error ERC7984AuthorizationCallerNotPayee(address caller, address payee);

    /**
     * @notice Returns the state of an authorization
     * @dev Nonces are randomly generated 32-byte data unique to the authorizer's address
     * @param authorizer Authorizer's address
     * @param nonce Nonce of the authorization
     * @return True if the nonce is used
     */
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool) {
        return _authorizationStates[authorizer][nonce];
    }

    /**
     * @notice Execute a confidential transfer with a signed authorization
     * @dev Anyone can submit this on behalf of the authorizer (facilitator pattern)
     * @param from Payer's address (Authorizer)
     * @param to Payee's address
     * @param value Plaintext amount to be transferred (will be encrypted on-chain)
     * @param validAfter The time after which this is valid (unix time)
     * @param validBefore The time before which this is valid (unix time)
     * @param nonce Unique nonce
     * @param v v of the signature
     * @param r r of the signature
     * @param s s of the signature
     * @return transferred The encrypted amount that was actually transferred
     */
    function confidentialTransferWithAuthorization(
        address from,
        address to,
        uint64 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (euint64 transferred) {
        return
            _confidentialTransferWithAuthorization(
                CONFIDENTIAL_TRANSFER_WITH_AUTHORIZATION_TYPEHASH,
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce,
                v,
                r,
                s
            );
    }

    /**
     * @notice Receive a confidential transfer with a signed authorization from the payer
     * @dev This has an additional check to ensure that the payee's address matches
     * the caller of this function to prevent front-running attacks.
     * @param from Payer's address (Authorizer)
     * @param to Payee's address (must be msg.sender)
     * @param value Plaintext amount to be transferred (will be encrypted on-chain)
     * @param validAfter The time after which this is valid (unix time)
     * @param validBefore The time before which this is valid (unix time)
     * @param nonce Unique nonce
     * @param v v of the signature
     * @param r r of the signature
     * @param s s of the signature
     * @return transferred The encrypted amount that was actually transferred
     */
    function confidentialReceiveWithAuthorization(
        address from,
        address to,
        uint64 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (euint64 transferred) {
        require(to == msg.sender, ERC7984AuthorizationCallerNotPayee(msg.sender, to));
        return
            _confidentialTransferWithAuthorization(
                CONFIDENTIAL_RECEIVE_WITH_AUTHORIZATION_TYPEHASH,
                from,
                to,
                value,
                validAfter,
                validBefore,
                nonce,
                v,
                r,
                s
            );
    }

    /**
     * @notice Execute a confidential transfer with a signed authorization using encrypted amount
     * @dev The amount is encrypted off-chain by the user for maximum privacy. The user signs
     * over a commitment (hash) of the encrypted amount. Facilitator verifies after by decrypting the result.
     * @param from Payer's address (Authorizer)
     * @param to Payee's address
     * @param encryptedAmount The encrypted amount (created off-chain by user)
     * @param inputProof The proof for the encrypted amount
     * @param validAfter The time after which this is valid (unix time)
     * @param validBefore The time before which this is valid (unix time)
     * @param nonce Unique nonce
     * @param v v of the signature
     * @param r r of the signature
     * @param s s of the signature
     * @return transferred The encrypted amount that was actually transferred
     */
    function confidentialTransferWithAuthorizationEncrypted(
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (euint64 transferred) {
        return
            _confidentialTransferWithAuthorizationEncrypted(
                CONFIDENTIAL_TRANSFER_WITH_AUTHORIZATION_ENCRYPTED_TYPEHASH,
                from,
                to,
                encryptedAmount,
                inputProof,
                validAfter,
                validBefore,
                nonce,
                v,
                r,
                s
            );
    }

    /**
     * @notice Receive a confidential transfer with encrypted amount (only recipient can submit)
     * @dev Same as confidentialTransferWithAuthorizationEncrypted but requires msg.sender == to
     * @param from Payer's address (Authorizer)
     * @param to Payee's address (must be msg.sender)
     * @param encryptedAmount The encrypted amount (created off-chain by user)
     * @param inputProof The proof for the encrypted amount
     * @param validAfter The time after which this is valid (unix time)
     * @param validBefore The time before which this is valid (unix time)
     * @param nonce Unique nonce
     * @param v v of the signature
     * @param r r of the signature
     * @param s s of the signature
     * @return transferred The encrypted amount that was actually transferred
     */
    function confidentialReceiveWithAuthorizationEncrypted(
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external returns (euint64 transferred) {
        require(to == msg.sender, ERC7984AuthorizationCallerNotPayee(msg.sender, to));
        return
            _confidentialTransferWithAuthorizationEncrypted(
                CONFIDENTIAL_RECEIVE_WITH_AUTHORIZATION_ENCRYPTED_TYPEHASH,
                from,
                to,
                encryptedAmount,
                inputProof,
                validAfter,
                validBefore,
                nonce,
                v,
                r,
                s
            );
    }

    /**
     * @notice Attempt to cancel an authorization
     * @dev The authorizer signs a cancel message, and anyone can submit it
     * @param authorizer Authorizer's address
     * @param nonce Nonce of the authorization
     * @param v v of the signature
     * @param r r of the signature
     * @param s s of the signature
     */
    function cancelAuthorization(address authorizer, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external {
        require(!_authorizationStates[authorizer][nonce], ERC7984AuthorizationAlreadyUsed(authorizer, nonce));

        bytes32 structHash = keccak256(abi.encode(CANCEL_AUTHORIZATION_TYPEHASH, authorizer, nonce));

        address signer = ECDSA.recover(_hashTypedDataV4(structHash), v, r, s);
        require(signer == authorizer, ERC7984AuthorizationInvalidSignature(signer, authorizer));

        _authorizationStates[authorizer][nonce] = true;
        emit AuthorizationCanceled(authorizer, nonce);
    }

    /**
     * @dev Internal function that executes the confidential transfer with authorization
     */
    function _confidentialTransferWithAuthorization(
        bytes32 typeHash,
        address from,
        address to,
        uint64 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal returns (euint64 transferred) {
        require(block.timestamp > validAfter, ERC7984AuthorizationNotYetValid(validAfter));
        require(block.timestamp < validBefore, ERC7984AuthorizationExpired(validBefore));
        require(!_authorizationStates[from][nonce], ERC7984AuthorizationAlreadyUsed(from, nonce));

        bytes32 structHash = keccak256(abi.encode(typeHash, from, to, value, validAfter, validBefore, nonce));

        address signer = ECDSA.recover(_hashTypedDataV4(structHash), v, r, s);
        require(signer == from, ERC7984AuthorizationInvalidSignature(signer, from));

        _authorizationStates[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);

        // Encrypt the plaintext value and execute transfer
        euint64 encryptedAmount = FHE.asEuint64(value);
        transferred = _transfer(from, to, encryptedAmount);

        // Grant facilitator (msg.sender) permission to decrypt the result
        FHE.allow(transferred, msg.sender);
    }

    /**
     * @dev Internal function that executes the confidential transfer with encrypted amount
     */
    function _confidentialTransferWithAuthorizationEncrypted(
        bytes32 typeHash,
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal returns (euint64 transferred) {
        _validateAuthorizationEncrypted(
            typeHash,
            from,
            to,
            encryptedAmount,
            inputProof,
            validAfter,
            validBefore,
            nonce,
            v,
            r,
            s
        );

        _authorizationStates[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);

        // Use the encrypted amount directly (no on-chain encryption needed)
        transferred = _transfer(from, to, FHE.fromExternal(encryptedAmount, inputProof));

        // Grant facilitator (msg.sender) permission to decrypt the result
        FHE.allow(transferred, msg.sender);
    }

    /**
     * @dev Validates an encrypted authorization signature (split out to reduce stack depth)
     */
    function _validateAuthorizationEncrypted(
        bytes32 typeHash,
        address from,
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) private view {
        require(block.timestamp > validAfter, ERC7984AuthorizationNotYetValid(validAfter));
        require(block.timestamp < validBefore, ERC7984AuthorizationExpired(validBefore));
        require(!_authorizationStates[from][nonce], ERC7984AuthorizationAlreadyUsed(from, nonce));

        // User signs over a commitment (hash) of the encrypted amount + proof
        bytes32 structHash = keccak256(
            abi.encode(
                typeHash,
                from,
                to,
                keccak256(abi.encode(encryptedAmount, inputProof)), // commitment inlined
                validAfter,
                validBefore,
                nonce
            )
        );

        address signer = ECDSA.recover(_hashTypedDataV4(structHash), v, r, s);
        require(signer == from, ERC7984AuthorizationInvalidSignature(signer, from));
    }
}

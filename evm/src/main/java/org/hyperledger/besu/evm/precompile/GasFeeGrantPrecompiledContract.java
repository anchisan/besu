/*
 * Copyright contributors to Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.evm.precompile;

import static java.nio.charset.StandardCharsets.UTF_8;

import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.datatypes.Address;
import org.hyperledger.besu.evm.account.MutableAccount;
import org.hyperledger.besu.evm.frame.ExceptionalHaltReason;
import org.hyperledger.besu.evm.frame.MessageFrame;
import org.hyperledger.besu.evm.gascalculator.GasCalculator;
import org.hyperledger.besu.evm.worldstate.WorldUpdater;

import java.util.Optional;
import javax.annotation.Nonnull;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.units.bigints.UInt256;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class GasFeeGrantPrecompiledContract extends AbstractPrecompiledContract {
  private static final Logger LOG = LoggerFactory.getLogger(GasFeeGrantPrecompiledContract.class);

//   /** Generate from "feegrant.flag", See https://eips.ethereum.org/EIPS/eip-7201 */
  /** Ownable */
  private static final Bytes OWNER_SIGNATURE =
      Hash.keccak256(Bytes.of("owner()".getBytes(UTF_8))).slice(0, 4);
  private static final Bytes INITIALIZED_SIGNATURE =
      Hash.keccak256(Bytes.of("initialized()".getBytes(UTF_8))).slice(0, 4);
  private static final Bytes INITIALIZE_OWNER_SIGNATURE =
      Hash.keccak256(Bytes.of("initializeOwner(address)".getBytes(UTF_8))).slice(0, 4);
  private static final Bytes TRANSFER_OWNERSHIP_SIGNATURE =
      Hash.keccak256(Bytes.of("transferOwnership(address)".getBytes(UTF_8))).slice(0, 4);

  /** GasFeeGrant */
  private static final Bytes ADDGRANTCONTRACT_SIGNATURE =
      Hash.keccak256(Bytes.of("addGrantContract(address,bytes4,address)".getBytes(UTF_8))).slice(0, 4);

  private static final Bytes REMOVEGRANTCONTRACT_SIGNATURE =
      Hash.keccak256(Bytes.of("removeGrantContract(address,bytes4,address)".getBytes(UTF_8))).slice(0, 4); 

  private static final Bytes IS_GRANTCONTRACT_SIGNATURE =
      Hash.keccak256(Bytes.of("isGrantContract(address,bytes4,address)".getBytes(UTF_8))).slice(0, 4); 

  private static final Bytes ADDGRANTUSER_SIGNATURE =
      Hash.keccak256(Bytes.of("addGrantUser(address,address)".getBytes(UTF_8))).slice(0, 4);

  private static final Bytes REMOVEGRANTUSER_SIGNATURE =
      Hash.keccak256(Bytes.of("removeGrantUser(address,address)".getBytes(UTF_8))).slice(0, 4);

  private static final Bytes IS_GRANTUSER_SIGNATURE =
      Hash.keccak256(Bytes.of("isGrantUser(address,address)".getBytes(UTF_8))).slice(0, 4);


  /** Storage Layout */
  private static final UInt256 INIT_SLOT = UInt256.ZERO;

  private static final UInt256 OWNER_SLOT = UInt256.ONE;

  /** mapping (byte) => granter   byte == contrat + selector + granter */ 
  private static final UInt256 GRANTCONTRACT_SLOT = UInt256.valueOf(2L);

  /** mapping (byte) => granter   byte == user + granter */
  private static final UInt256 GRANTUSER_SLOT = UInt256.valueOf(3L);

  /** Returns */
  private static final Bytes FALSE =
      Bytes.fromHexString("0x0000000000000000000000000000000000000000000000000000000000000000");

  private static final Bytes TRUE =
      Bytes.fromHexString("0x0000000000000000000000000000000000000000000000000000000000000001");

  public GasFeeGrantPrecompiledContract(final GasCalculator gasCalculator) {
    super("GasFeeGrantPrecompiledContract", gasCalculator);
  }

  private UInt256 storageSlotGrantContract(final Bytes toAddress, final Bytes funcSig, final Bytes granter) { 
    final Bytes32 root = Hash.keccak256(Bytes.concatenate(Bytes32.wrap(GRANTCONTRACT_SLOT), Bytes32.leftPad(toAddress)));
    final Bytes32 preslot = Hash.keccak256(Bytes.concatenate(root, Bytes32.leftPad(funcSig)));
    final Bytes32 slot = Hash.keccak256(Bytes.concatenate(preslot, Bytes32.leftPad(granter)));
    return UInt256.fromBytes(slot);
  }

  private UInt256 storageSlotGrantUser(final Bytes fromAddress, final Bytes granter) {
    final Bytes32 root = Hash.keccak256(Bytes.concatenate(Bytes32.wrap(GRANTUSER_SLOT), Bytes32.leftPad(fromAddress)));
    final Bytes32 slot = Hash.keccak256(Bytes.concatenate(root, Bytes32.leftPad(granter)));
    return UInt256.fromBytes(slot);
  }

  /** Modifier */
  private Bytes onlyOwner(final MutableAccount contract, final Address senderAddress) {
    final Address storedOwner = Address.wrap(contract.getStorageValue(OWNER_SLOT).slice(12, 20));
    if (storedOwner.equals(senderAddress)) {
      return TRUE;
    } else {
      return FALSE;
    }
  }

  private Bytes owner(final MutableAccount contract) {
    return contract.getStorageValue(OWNER_SLOT);
  }

  private Bytes initialized(final MutableAccount contract) {
    return contract.getStorageValue(INIT_SLOT);
  }

  private Bytes initializeOwner(final MutableAccount contract, final Bytes calldata) {
    if (initialized(contract).equals(TRUE)) {
      return FALSE;
    } else {
      final UInt256 initialOwner = UInt256.fromBytes(calldata);
      if (initialOwner.isZero()) {
        return FALSE;
      }
      if (contract.getNonce() == 0L) {
        contract.incrementNonce();
      }
      contract.setStorageValue(OWNER_SLOT, initialOwner);
      contract.setStorageValue(INIT_SLOT, UInt256.ONE);
      return TRUE;
    }
  }

  private Bytes transferOwnership(
      final MutableAccount contract, final Address senderAddress, final Bytes calldata) {
    if (onlyOwner(contract, senderAddress).isZero()) {
      return FALSE;
    } else {
      final UInt256 newOwner = UInt256.fromBytes(calldata);
      if (newOwner.isZero()) {
        return FALSE;
      }
      contract.setStorageValue(OWNER_SLOT, newOwner);
      return TRUE;
    }
  }


  private Bytes addGrantContract(
      final MutableAccount contract, final Address senderAddress, final Bytes calldata) { // revise V2
    if (onlyOwner(contract, senderAddress).isZero()) {
      return FALSE;
    } else {
      final Bytes toBytes = calldata.slice(12, 20);
      final Bytes funcsig = calldata.slice(32, 4);
      final Address granterAddress = Address.wrap(calldata.slice(76, 20));
      // preventing add zero address to register
      if (Address.wrap(calldata.slice(12, 20)).equals(Address.ZERO) || granterAddress.equals(Address.ZERO)) {
        return FALSE;
      }
      final UInt256 slot = storageSlotGrantContract(toBytes, funcsig, calldata.slice(76, 20));
      contract.setStorageValue(slot, UInt256.fromBytes(calldata.slice(64)));
      return TRUE;
    }
  }

  private Bytes isGrantContract(final MutableAccount contract, final Bytes calldata) { // revise V2
    final Bytes funcsig = calldata.slice(32, 4);
    final UInt256 slot = storageSlotGrantContract(calldata.slice(12, 20), funcsig, calldata.slice(76, 20));
    if (contract.getStorageValue(slot).isZero()) {
      return FALSE;
    } else {
      return TRUE;
    }
  }

   private Bytes removeGrantContract(
     final MutableAccount contract, final Address senderAddress, final Bytes calldata) { // revise V2
    if (onlyOwner(contract, senderAddress).isZero()) {
      return FALSE;
    } else {
    final Bytes funcsig = calldata.slice(32, 4);
    final UInt256 slot = storageSlotGrantContract(calldata.slice(12, 20), funcsig, calldata.slice(76, 20));
      if (contract.getStorageValue(slot).isZero()) {
        return FALSE;
      }
      
      contract.setStorageValue(slot, UInt256.ZERO);
      return TRUE;
    }
  }

   private Bytes addGrantUser(
      final MutableAccount contract, final Address senderAddress, final Bytes calldata) {
    if (onlyOwner(contract, senderAddress).isZero()) {
      return FALSE;
    } else {
      final Bytes fromBytes = calldata.slice(12, 20);
      final Bytes granterBytes = calldata.slice(44, 20);
      // preventing add zero address to register
      if (Address.wrap(calldata.slice(12, 20)).equals(Address.ZERO) || Address.wrap(calldata.slice(44, 20)).equals(Address.ZERO)) {
        return FALSE;
      }
      final UInt256 slot = storageSlotGrantUser(fromBytes, granterBytes);
      contract.setStorageValue(slot, UInt256.fromBytes(calldata.slice(32)));
      return TRUE;
    }
  }

  private Bytes removeGrantUser(
       final MutableAccount contract, final Address senderAddress, final Bytes calldata) {
    if (onlyOwner(contract, senderAddress).isZero()) {
      return FALSE;
    } else {
      final UInt256 slot = storageSlotGrantUser(calldata.slice(12, 20), calldata.slice(44, 20));

      if (contract.getStorageValue(slot).isZero()) {
        return FALSE;
      }
      contract.setStorageValue(slot, UInt256.ZERO);
      return TRUE;
    }
  }

  private Bytes isGrantUser(final MutableAccount contract, final Bytes calldata) {
    final UInt256 slot = storageSlotGrantUser(calldata.slice(12, 20), calldata.slice(44, 20));
    if (contract.getStorageValue(slot).isZero()) {
      return FALSE;
    } else {
      return TRUE;
    }
  }
  
  @Override
  public long gasRequirement(final Bytes input) {
    final Bytes function = input.slice(0, 4);
    if (function.equals(INITIALIZE_OWNER_SIGNATURE)
        || function.equals(TRANSFER_OWNERSHIP_SIGNATURE)
        || function.equals(ADDGRANTCONTRACT_SIGNATURE)
        || function.equals(REMOVEGRANTCONTRACT_SIGNATURE)
        || function.equals(ADDGRANTUSER_SIGNATURE)
        || function.equals(REMOVEGRANTUSER_SIGNATURE)) {
      // gas cost for wite operation.
      return 2000;
    } else {
      // gas cost for write operation.
      return 1000;
    }
  }

  @Nonnull
  @Override
  public PrecompileContractResult computePrecompile(
      final Bytes input, @Nonnull final MessageFrame messageFrame) {
    if (input.isEmpty()) {
      return PrecompileContractResult.halt(
          null, Optional.of(ExceptionalHaltReason.PRECOMPILE_ERROR));
    } else {
      final boolean isStaticCall = messageFrame.isStatic();
      final Bytes function = input.slice(0, 4);
      final Bytes calldata = input.slice(4);
      final WorldUpdater worldUpdater = messageFrame.getWorldUpdater();
      final Address senderAddress = messageFrame.getSenderAddress();
      final MutableAccount precompile = worldUpdater.getOrCreate(Address.GASFEE_GRANT);
      if (function.equals(OWNER_SIGNATURE)) {
        return PrecompileContractResult.success(owner(precompile));
      } else if (function.equals(INITIALIZED_SIGNATURE)) {
        return PrecompileContractResult.success(initialized(precompile));
      } else if (function.equals(INITIALIZE_OWNER_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(initializeOwner(precompile, calldata));
      } else if (function.equals(TRANSFER_OWNERSHIP_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(
            transferOwnership(precompile, senderAddress, calldata));
      } else if (function.equals(ADDGRANTCONTRACT_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(
            addGrantContract(precompile, senderAddress, calldata));
      } else if (function.equals(REMOVEGRANTCONTRACT_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(
            removeGrantContract(precompile, senderAddress, calldata));
      } else if (function.equals(IS_GRANTCONTRACT_SIGNATURE)) {
        return PrecompileContractResult.success(isGrantContract(precompile, calldata));
      } else if (function.equals(ADDGRANTUSER_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(
            addGrantUser(precompile, senderAddress, calldata));
      } else if (function.equals(REMOVEGRANTUSER_SIGNATURE) && !isStaticCall) {
        return PrecompileContractResult.success(
            removeGrantUser(precompile, senderAddress, calldata));
      } else if (function.equals(IS_GRANTUSER_SIGNATURE)) {
        return PrecompileContractResult.success(isGrantUser(precompile, calldata));
      } else {
        LOG.debug("Failed function {} not found", function);
        return PrecompileContractResult.halt(
            null, Optional.of(ExceptionalHaltReason.PRECOMPILE_ERROR));
      }
    }
  }
}

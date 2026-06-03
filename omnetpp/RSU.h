/*
 * RSU.h — RSU Application Header
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * RSU Responsibilities (Step 3, 4, 5 of Methodology):
 * - STEP 3: Receive encrypted vehicle details, decrypt, forward to Fog Node
 * - STEP 4: Receive VDF challenge from Fog Node, broadcast to all vehicles
 * - STEP 5: Receive encrypted VDF response from vehicle, forward to Fog Node
 *
 * RSU Attributes:
 * - RSU_ID: RSU1
 * - Position: (500, 500)
 * - Communication Range: 500 m
 * - Connected Fog Node: F1
 * - Broadcast Interval: 10 sec
 *
 * All communication uses RSA encryption/decryption:
 * - Vehicle → RSU: encrypted with RSU's public key, decrypted with RSU's private key
 * - RSU → Fog Node: encrypted with Fog Node's public key, decrypted with Fog's private key
 * - Fog Node → RSU: encrypted with RSU's public key, decrypted with RSU's private key
 * - RSU → Vehicle: broadcast (no encryption for challenge parameters)
 */

#ifndef RSU_H_
#define RSU_H_

#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
#include <string>
#include <vector>
#include <openssl/rsa.h>

using namespace veins;

/**
 * RSUApp — Roadside Unit Application Module
 *
 * Acts as a relay between vehicles and the Fog Node.
 * Handles encryption/decryption of messages using RSA.
 * Broadcasts VDF challenge parameters to all vehicles in range.
 */
class RSUApp : public DemoBaseApplLayer {
public:
    virtual void initialize(int stage) override;
    virtual void finish() override;

protected:
    virtual void onWSM(BaseFrame1609_4* wsm) override;
    virtual void onBSM(DemoSafetyMessage* bsm) override;
    virtual void handleSelfMsg(cMessage* msg) override;

private:
    // ========================
    // RSU IDENTITY
    // ========================
    std::string rsuId;               // "RSU1"

    // ========================
    // RSU POSITION
    // ========================
    double rsuPositionX;             // 500.0
    double rsuPositionY;             // 500.0

    // ========================
    // COMMUNICATION PARAMETERS
    // ========================
    double communicationRange;       // 500 meters
    double broadcastInterval;        // 10 seconds

    // ========================
    // RSA KEYS
    // ========================
    RSA* rsaKeyPair;                 // RSU's RSA key pair
    RSA* fogNodePublicKey;           // Fog Node's public key
    int rsaKeySize;                  // 512 bits

    // ========================
    // CONNECTED FOG NODE
    // ========================
    std::string connectedFogNode;    // "F1"

    // ========================
    // TIMERS
    // ========================
    cMessage* broadcastTimer;        // Timer for broadcasting challenges

    // ========================
    // CURRENT CHALLENGE DATA
    // ========================
    std::string currentChallengeData; // Encrypted challenge from Fog Node

    // ========================
    // PRIVATE METHODS
    // ========================

    /**
     * Generate RSA key pair for the RSU.
     */
    void generateRSAKeys();

    /**
     * Decrypt data received from a vehicle using RSU's private key (Step 3).
     */
    std::string decryptFromVehicle(const std::string& ciphertext);

    /**
     * Encrypt data for Fog Node using Fog Node's public key (Step 3).
     */
    std::string encryptForFogNode(const std::string& plaintext);

    /**
     * Decrypt data received from Fog Node using RSU's private key (Step 4).
     */
    std::string decryptFromFogNode(const std::string& ciphertext);

    /**
     * Broadcast VDF challenge parameters to all vehicles (Step 4).
     * Broadcasts: Fog_ID, Timestamp, Nonce, Delay Parameter (t)
     * No encryption — broadcast is plaintext.
     */
    void broadcastChallenge();

    /**
     * Forward vehicle's VDF response to Fog Node (Step 5).
     * Response is encrypted using Fog Node's public key.
     */
    void forwardResponseToFogNode(const std::string& vehicleId,
                                   const std::string& response);

    /**
     * Forward vehicle details to Fog Node (Step 3).
     * Details are encrypted using Fog Node's public key.
     */
    void forwardDetailsToFogNode(const std::string& vehicleId,
                                  const std::string& details);
};

#endif /* RSU_H_ */

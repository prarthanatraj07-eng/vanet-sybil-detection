/*
 * VehicleApp.h — Vehicle Application Header
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * This header defines the VehicleApp class for the vehicle module.
 *
 * Vehicle Responsibilities (Step 3, 4, 5 of Methodology):
 * - STEP 3: Send encrypted vehicle details to RSU (Vehicle_ID, Position, Timestamp)
 * - STEP 4: Receive broadcast challenge parameters from RSU
 *           Generate vehicle-specific challenge: x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
 * - STEP 5: Solve VDF puzzle: y = x^t mod N (t=5, N=1009)
 *           Send encrypted VDF response to RSU
 *
 * All vehicle-to-RSU communication is encrypted using RSA:
 * - Vehicle encrypts using RSU's public key
 * - RSU decrypts using its private key
 */

#ifndef VEHICLEAPP_H_
#define VEHICLEAPP_H_

#include "veins/modules/application/ieee80211p/DemoBaseApplLayer.h"
#include <string>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/pem.h>

using namespace veins;

/**
 * VehicleApp — Vehicle Application Module
 *
 * Handles VDF challenge computation and encrypted communication with RSU.
 * Each vehicle has a unique Certificate_ID and RSA key pair.
 */
class VehicleApp : public DemoBaseApplLayer {
public:
    // Initialize the vehicle application module
    virtual void initialize(int stage) override;

    // Clean up resources
    virtual void finish() override;

protected:
    // Handle incoming messages from RSU (challenge broadcasts)
    virtual void onWSM(BaseFrame1609_4* wsm) override;

    // Handle beacon messages
    virtual void onBSM(DemoSafetyMessage* bsm) override;

    // Handle self-messages (timers)
    virtual void handleSelfMsg(cMessage* msg) override;

    // Handle position updates from SUMO via TraCI
    virtual void handlePositionUpdate(cObject* obj) override;

private:
    // ========================
    // VEHICLE IDENTITY (Step 2 — Registration)
    // ========================
    std::string vehicleId;           // Vehicle_ID (e.g., "V1", "V2", ...)
    std::string certificateId;       // Certificate_ID (e.g., "Cert_V1")
    std::string vehicleType;         // Vehicle Type = "Car"

    // ========================
    // RSA KEY PAIR (Step 2 — Pre-registered with CA)
    // ========================
    RSA* rsaKeyPair;                 // Vehicle's RSA key pair
    RSA* rsuPublicKey;               // RSU's public key (for encrypting messages to RSU)
    int rsaKeySize;                  // Key size (512 bits for simulation)

    // ========================
    // POSITION & SPEED (Step 1 — From SUMO)
    // ========================
    double positionX;                // Current X position from SUMO
    double positionY;                // Current Y position from SUMO
    double speed;                    // Current speed from SUMO (m/s)
    double prevPositionX;            // Previous X position (for spatial scoring)
    double prevPositionY;            // Previous Y position
    simtime_t prevTimestamp;         // Previous timestamp

    // ========================
    // VDF PARAMETERS (Step 4, 5)
    // ========================
    int delayParameter;              // t = 5 (fixed, from Fog Node)
    int vdfModulus;                   // N = 1009 (fixed)
    std::string hashFunction;        // "SHA-256"
    double communicationRange;       // 300 meters

    // ========================
    // CHALLENGE STATE
    // ========================
    std::string currentFogId;        // Fog_ID from current challenge
    std::string currentNonce;        // Nonce from current challenge
    simtime_t challengeTimestamp;     // Timestamp of current challenge
    bool hasPendingChallenge;        // Whether vehicle has an unsolved challenge

    // ========================
    // PRIVATE METHODS
    // ========================

    /**
     * Generate RSA key pair for this vehicle.
     * Called during initialization (Step 2 — Registration).
     */
    void generateRSAKeys();

    /**
     * Encrypt data using the RSU's public key.
     * Used for all vehicle-to-RSU communication (Step 3).
     *
     * @param plaintext The data to encrypt
     * @return Encrypted data as a string
     */
    std::string encryptWithRSU(const std::string& plaintext);

    /**
     * Compute the VDF challenge hash (Step 4).
     * x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
     *
     * @param fogId      Fog Node identifier
     * @param timestamp  Current simulation timestamp
     * @param nonce      Random nonce from Fog Node
     * @param vehicleId  This vehicle's ID
     * @param t          Delay parameter (5)
     * @return SHA-256 hash as integer (for VDF computation)
     */
    long long computeChallengeHash(const std::string& fogId,
                                    const std::string& timestamp,
                                    const std::string& nonce,
                                    const std::string& vehicleId,
                                    int t);

    /**
     * Solve the VDF puzzle (Step 5).
     * y = x^t mod N
     *
     * @param x  Hash output from computeChallengeHash
     * @param t  Delay parameter = 5
     * @param N  Modulus = 1009
     * @return VDF response y
     */
    long long solveVDF(long long x, int t, int N);

    /**
     * Send vehicle details to RSU (Step 3).
     * Details are encrypted using RSU's public key.
     * Includes: Vehicle_ID, Position_X, Position_Y, Timestamp
     */
    void sendDetailsToRSU();

    /**
     * Send VDF response to RSU (Step 5).
     * Response is encrypted using RSU's public key.
     *
     * @param response The VDF response y
     */
    void sendVDFResponse(long long response);

    /**
     * Check if this vehicle is within RSU communication range.
     * Vehicle communication range: 300m, RSU range: 500m
     *
     * @return true if within range of RSU1 at (500, 500)
     */
    bool isInRSURange();
};

#endif /* VEHICLEAPP_H_ */

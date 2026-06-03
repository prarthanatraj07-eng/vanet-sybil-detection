/*
 * FogNode.h — Fog Node Application Header
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * Fog Node Responsibilities (Step 4, 6, 7, 8 of Methodology):
 * - STEP 4: Create VDF puzzles every 10 seconds, send to RSU for broadcast
 * - STEP 6: Compute Suspicion Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
 * - STEP 7: Compute Threshold = average of all suspicion scores
 * - STEP 8: Classify vehicles as Sybil (SS > Threshold) or Genuine (SS <= Threshold)
 *
 * Fog Node Attributes:
 * - Fog_ID: F1
 * - Challenge Interval: 10 sec
 * - Delay Parameter (t): 5
 * - Hash Function: SHA-256
 * - Nonce: Random number, regenerated every 10 seconds
 * - Threshold Method: Average SS
 * - Connected RSUs: RSU1, RSU2
 */

#ifndef FOGNODE_H_
#define FOGNODE_H_

#include <omnetpp.h>
#include <string>
#include <map>
#include <vector>
#include <openssl/rsa.h>
#include <openssl/sha.h>

using namespace omnetpp;

/**
 * VehicleRecord — Stores per-vehicle data collected at the Fog Node
 * Used for suspicion score computation (Step 6)
 */
struct VehicleRecord {
    std::string vehicleId;
    double positionX;
    double positionY;
    double prevPositionX;
    double prevPositionY;
    double speed;
    simtime_t timestamp;
    simtime_t prevTimestamp;
    long long expectedResponse;    // Expected VDF response
    long long receivedResponse;    // Received VDF response from vehicle
    double t_actual;               // Actual time taken by vehicle to solve VDF
    double t_expected;             // Expected time for VDF computation
    double vdfScore;               // VDF Score
    double spatialScore;           // Spatial Score
    double suspicionScore;         // Combined Suspicion Score
    std::string classification;    // "Sybil" or "Genuine" (predicted by Fog Node)
};

/**
 * FogNodeApp — Fog Node Application Module
 *
 * Central processing node that:
 * 1. Generates VDF challenges every 10 seconds
 * 2. Receives VDF responses from vehicles (via RSU)
 * 3. Computes suspicion scores (VDF + Spatial)
 * 4. Determines threshold (average of all scores)
 * 5. Classifies each vehicle as Sybil or Genuine
 */
class FogNodeApp : public cSimpleModule {
public:
    virtual void initialize() override;
    virtual void handleMessage(cMessage* msg) override;
    virtual void finish() override;

private:
    // ========================
    // FOG NODE IDENTITY
    // ========================
    std::string fogId;               // "F1"
    int rsaKeySize;                  // 512 bits

    // ========================
    // RSA KEYS
    // ========================
    RSA* rsaKeyPair;                 // Fog Node's RSA key pair
    RSA* rsuPublicKey;               // RSU's public key (for encrypting messages to RSU)

    // ========================
    // VDF CHALLENGE PARAMETERS (Step 4)
    // ========================
    double challengeInterval;        // 10 seconds
    int delayParameter;              // t = 5 (fixed)
    int vdfModulus;                   // N = 1009 (fixed)
    std::string hashFunction;        // "SHA-256"
    int currentNonce;                // Random nonce, regenerated every 10 seconds
    int roundNumber;                 // Current challenge round

    // ========================
    // SCORE WEIGHTS (Step 6)
    // ========================
    double vdfScoreWeight;           // 0.5
    double spatialScoreWeight;       // 0.5

    // ========================
    // THRESHOLD (Step 7)
    // ========================
    std::string thresholdMethod;     // "average"

    // ========================
    // VEHICLE DATA STORAGE
    // ========================
    std::map<std::string, VehicleRecord> vehicleRecords; // Per-vehicle data
    std::vector<double> allSuspicionScores;              // All scores for threshold

    // ========================
    // CONNECTED RSUs
    // ========================
    std::vector<std::string> connectedRSUs;

    // ========================
    // TIMERS
    // ========================
    cMessage* challengeTimer;        // Timer for generating new challenges

    // ========================
    // PRIVATE METHODS
    // ========================

    /**
     * Generate a new random nonce (Step 4).
     * Called every 10 seconds when a new puzzle is created.
     * @return Random integer nonce
     */
    int generateNonce();

    /**
     * Generate RSA key pair for the Fog Node.
     */
    void generateRSAKeys();

    /**
     * Create and send a new VDF challenge to RSU (Step 4).
     * Challenge parameters: Fog_ID, Timestamp, Nonce, Delay_Parameter (t)
     */
    void createAndSendChallenge();

    /**
     * Compute expected VDF response for a vehicle (Step 4).
     * x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
     * expected_y = x^t mod N
     */
    long long computeExpectedResponse(const std::string& vehicleId,
                                       const std::string& timestamp,
                                       int nonce);

    /**
     * Process a VDF response received from a vehicle (Step 5 → Step 6).
     * Decrypts the response and stores it for scoring.
     */
    void processVDFResponse(const std::string& vehicleId,
                            long long receivedResponse,
                            double responseTime);

    /**
     * Compute VDF Score for a vehicle (Step 6).
     * VDF_Score = min(|t_actual - t_expected| / t_expected, 1)
     */
    double computeVDFScore(double t_actual, double t_expected);

    /**
     * Compute Spatial Score for a vehicle (Step 6).
     *
     * Step 1: D_i = sqrt((x1-x2)^2 + (y1-y2)^2)  — actual distance
     * Step 2: E_i = Speed_i × Δt                    — expected distance
     * Step 3: Error_i = |D_i - E_i| / E_i           — movement error
     * Step 4: Spatial_Score = min(Error_i, 1)        — normalized [0,1]
     */
    double computeSpatialScore(const VehicleRecord& record);

    /**
     * Compute combined Suspicion Score (Step 6).
     * Suspicion_Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
     */
    double computeSuspicionScore(double vdfScore, double spatialScore);

    /**
     * Compute threshold from all suspicion scores (Step 7).
     * Threshold = sum(SS) / N
     */
    double computeThreshold();

    /**
     * Classify all vehicles as Sybil or Genuine (Step 8).
     * If SS > Threshold → Sybil
     * If SS <= Threshold → Genuine
     */
    void classifyVehicles();

    /**
     * Encrypt data using RSU's public key.
     */
    std::string encryptForRSU(const std::string& plaintext);

    /**
     * Decrypt data received from RSU using Fog Node's private key.
     */
    std::string decryptFromRSU(const std::string& ciphertext);
};

#endif /* FOGNODE_H_ */

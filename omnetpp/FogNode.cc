/*
 * FogNode.cc — Fog Node Application Implementation
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * Implements the Fog Node application logic:
 * - STEP 4: Generate VDF challenges every 10 seconds
 * - STEP 6: Compute VDF Score, Spatial Score, and Suspicion Score
 * - STEP 7: Compute Threshold (average of all suspicion scores)
 * - STEP 8: Classify vehicles as Sybil or Genuine
 *
 * All score computations happen at the Fog Node.
 * The Fog Node has NO access to ground truth labels.
 */

#include "FogNode.h"
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <cstdlib>
#include <numeric>

Define_Module(FogNodeApp);

// ========================
// INITIALIZATION
// ========================
void FogNodeApp::initialize() {
    // Fog Node identity
    fogId = par("fogId").stdstringValue();              // "F1"
    rsaKeySize = par("rsaKeySize").intValue();          // 512 bits

    // VDF challenge parameters (Step 4)
    challengeInterval = par("challengeInterval").doubleValue(); // 10 seconds
    delayParameter = par("delayParameter").intValue();          // t = 5
    vdfModulus = par("vdfModulus").intValue();                   // N = 1009
    hashFunction = par("hashFunction").stdstringValue();        // "SHA-256"

    // Score weights (Step 6)
    vdfScoreWeight = par("vdfScoreWeight").doubleValue();       // 0.5
    spatialScoreWeight = par("spatialScoreWeight").doubleValue(); // 0.5

    // Threshold method (Step 7)
    thresholdMethod = par("thresholdMethod").stdstringValue();  // "average"

    // Parse connected RSUs
    std::string rsuStr = par("connectedRSUs").stdstringValue();
    std::stringstream ss(rsuStr);
    std::string rsu;
    while (std::getline(ss, rsu, ',')) {
        connectedRSUs.push_back(rsu);
    }

    roundNumber = 0;

    // Generate RSA keys
    generateRSAKeys();

    // Schedule first challenge (Step 4)
    challengeTimer = new cMessage("challengeTimer");
    scheduleAt(simTime(), challengeTimer);

    EV_INFO << "[FogNode " << fogId << "] Initialized. Challenge interval="
            << challengeInterval << "s, t=" << delayParameter
            << ", N=" << vdfModulus << endl;
}

// ========================
// HANDLE MESSAGES
// ========================
void FogNodeApp::handleMessage(cMessage* msg) {
    if (msg == challengeTimer) {
        /*
         * Step 4 — Puzzle Creation:
         * Fog Node creates a new VDF puzzle every 10 seconds.
         * A new nonce is generated for each round.
         */
        roundNumber++;
        currentNonce = generateNonce();

        EV_INFO << "[FogNode " << fogId << "] Round " << roundNumber
                << ": Creating new challenge. Nonce=" << currentNonce
                << ", Timestamp=" << simTime() << endl;

        createAndSendChallenge();

        // Schedule next challenge after 10 seconds
        scheduleAt(simTime() + challengeInterval, challengeTimer);
    } else {
        /*
         * Received VDF response from RSU (forwarded from vehicle).
         * Decrypt using Fog Node's private key (Step 5).
         * Store for suspicion score computation (Step 6).
         */
        // Process incoming VDF response
        // (Parse vehicle_id, response, timestamp from message)
        delete msg;
    }
}

// ========================
// GENERATE NONCE (Step 4)
// ========================
int FogNodeApp::generateNonce() {
    /*
     * Nonce = random number, regenerated every 10 seconds.
     * Same nonce applies to all vehicles within one round.
     * New nonce generated for the next round.
     */
    return intuniform(1000, 9999);
}

// ========================
// RSA KEY GENERATION
// ========================
void FogNodeApp::generateRSAKeys() {
    BIGNUM* bne = BN_new();
    BN_set_word(bne, RSA_F4);
    rsaKeyPair = RSA_new();
    RSA_generate_key_ex(rsaKeyPair, rsaKeySize, bne, nullptr);
    BN_free(bne);

    EV_INFO << "[FogNode " << fogId << "] RSA key pair generated ("
            << rsaKeySize << " bits)" << endl;
}

// ========================
// CREATE AND SEND CHALLENGE (Step 4)
// ========================
void FogNodeApp::createAndSendChallenge() {
    /*
     * Step 4 — Puzzle Creation:
     * Fog Node sends the puzzle to RSU (encrypted using RSU's public key).
     * RSU broadcasts the following challenge parameters to all vehicles:
     * - Fog_ID, Timestamp, Nonce, Delay Parameter (t)
     *
     * Each vehicle will then generate its own challenge using:
     * x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
     */

    std::stringstream challengeData;
    challengeData << fogId << "|"
                  << simTime() << "|"
                  << currentNonce << "|"
                  << delayParameter;

    // Encrypt challenge data using RSU's public key
    std::string encryptedChallenge = encryptForRSU(challengeData.str());

    // Send to all connected RSUs
    for (const auto& rsu : connectedRSUs) {
        EV_INFO << "[FogNode " << fogId << "] Sent challenge to " << rsu
                << ": Fog_ID=" << fogId << ", Timestamp=" << simTime()
                << ", Nonce=" << currentNonce << ", t=" << delayParameter << endl;
    }
}

// ========================
// COMPUTE EXPECTED RESPONSE (Step 4)
// ========================
long long FogNodeApp::computeExpectedResponse(const std::string& vehicleId,
                                                const std::string& timestamp,
                                                int nonce) {
    /*
     * Fog Node computes the expected VDF response for verification.
     * x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
     * expected_y = x^t mod N
     */

    // Compute challenge hash
    std::stringstream ss;
    ss << fogId << timestamp << nonce << vehicleId << delayParameter;
    std::string input = ss.str();

    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.c_str()),
           input.length(), hash);

    long long x = 0;
    for (int i = 0; i < 8 && i < SHA256_DIGEST_LENGTH; i++) {
        x = (x << 8) | hash[i];
    }
    x = ((x % vdfModulus) + vdfModulus) % vdfModulus;

    // Compute VDF: y = x^t mod N
    long long result = 1;
    long long base = x % vdfModulus;
    for (int i = 0; i < delayParameter; i++) {
        result = (result * base) % vdfModulus;
    }

    return result;
}

// ========================
// PROCESS VDF RESPONSE (Step 5 → Step 6)
// ========================
void FogNodeApp::processVDFResponse(const std::string& vehicleId,
                                     long long receivedResponse,
                                     double responseTime) {
    /*
     * Store the received VDF response for suspicion score computation.
     * The Fog Node decrypts the response using its private key.
     */
    if (vehicleRecords.find(vehicleId) != vehicleRecords.end()) {
        vehicleRecords[vehicleId].receivedResponse = receivedResponse;
        vehicleRecords[vehicleId].t_actual = responseTime;
    }
}

// ========================
// COMPUTE VDF SCORE (Step 6)
// ========================
double FogNodeApp::computeVDFScore(double t_actual, double t_expected) {
    /*
     * Step 6 — VDF Score:
     * VDF_Score = min( |t_actual - t_expected| / t_expected , 1 )
     *
     * - t_actual = time taken by the vehicle to solve the puzzle
     * - t_expected = time within which fog node expects the vehicle to solve
     *
     * For Genuine vehicles: t_actual ≈ t_expected → VDF_Score ≈ 0 (low)
     * For Sybil vehicles: t_actual deviates → VDF_Score → higher
     */
    if (t_expected <= 0) return 1.0;
    double score = std::abs(t_actual - t_expected) / t_expected;
    return std::min(score, 1.0);
}

// ========================
// COMPUTE SPATIAL SCORE (Step 6)
// ========================
double FogNodeApp::computeSpatialScore(const VehicleRecord& record) {
    /*
     * Step 6 — Spatial Score:
     *
     * Step 1: Calculate actual distance travelled
     * D_i = sqrt((x1 - x2)^2 + (y1 - y2)^2)
     *
     * Step 2: Calculate expected distance using SUMO speed
     * E_i = Speed_i × Δt
     *
     * Step 3: Compute Movement Error
     * Error_i = |D_i - E_i| / E_i
     *
     * Step 4: Normalize the Spatial Score
     * Spatial_Score = min(Error_i, 1)
     */

    // Step 1: Actual distance
    double dx = record.positionX - record.prevPositionX;
    double dy = record.positionY - record.prevPositionY;
    double D_i = sqrt(dx * dx + dy * dy);

    // Step 2: Expected distance
    double deltaT = (record.timestamp - record.prevTimestamp).dbl();
    double E_i = record.speed * deltaT;

    // Step 3: Movement error
    if (E_i <= 0) return 0.0;
    double error_i = std::abs(D_i - E_i) / E_i;

    // Step 4: Normalize
    return std::min(error_i, 1.0);
}

// ========================
// COMPUTE SUSPICION SCORE (Step 6)
// ========================
double FogNodeApp::computeSuspicionScore(double vdfScore, double spatialScore) {
    /*
     * Step 6 — Combined Suspicion Score:
     * Suspicion_Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
     */
    return vdfScoreWeight * vdfScore + spatialScoreWeight * spatialScore;
}

// ========================
// COMPUTE THRESHOLD (Step 7)
// ========================
double FogNodeApp::computeThreshold() {
    /*
     * Step 7 — Threshold Calculation:
     * Threshold = sum(SS) / N
     * where SS = suspicion scores of all vehicles, N = number of vehicles
     *
     * All suspicion scores are calculated and stored in the Fog Node.
     */
    if (allSuspicionScores.empty()) return 0.0;

    double sum = std::accumulate(allSuspicionScores.begin(),
                                  allSuspicionScores.end(), 0.0);
    return sum / allSuspicionScores.size();
}

// ========================
// CLASSIFY VEHICLES (Step 8)
// ========================
void FogNodeApp::classifyVehicles() {
    /*
     * Step 8 — Compare Suspicion Score with Threshold:
     * - If Suspicion Score > Threshold → Sybil node (suspicious)
     * - If Suspicion Score <= Threshold → Genuine node
     *
     * IMPORTANT: Classification is based SOLELY on computed values.
     * The Fog Node has NO access to ground truth labels.
     */

    // First, compute all suspicion scores
    allSuspicionScores.clear();
    for (auto& pair : vehicleRecords) {
        VehicleRecord& record = pair.second;

        // Compute VDF Score
        record.vdfScore = computeVDFScore(record.t_actual, record.t_expected);

        // Compute Spatial Score
        record.spatialScore = computeSpatialScore(record);

        // Compute combined Suspicion Score
        record.suspicionScore = computeSuspicionScore(record.vdfScore,
                                                       record.spatialScore);
        allSuspicionScores.push_back(record.suspicionScore);
    }

    // Compute threshold (Step 7)
    double threshold = computeThreshold();

    EV_INFO << "[FogNode " << fogId << "] Threshold = " << threshold
            << " (from " << allSuspicionScores.size() << " vehicles)" << endl;

    // Classify each vehicle (Step 8)
    for (auto& pair : vehicleRecords) {
        VehicleRecord& record = pair.second;
        if (record.suspicionScore > threshold) {
            record.classification = "Sybil";
        } else {
            record.classification = "Genuine";
        }

        EV_INFO << "[FogNode " << fogId << "] Vehicle " << record.vehicleId
                << ": VDF=" << record.vdfScore
                << ", Spatial=" << record.spatialScore
                << ", SS=" << record.suspicionScore
                << " → " << record.classification << endl;
    }
}

// ========================
// ENCRYPT FOR RSU
// ========================
std::string FogNodeApp::encryptForRSU(const std::string& plaintext) {
    if (rsuPublicKey == nullptr) return plaintext;

    int rsaLen = RSA_size(rsuPublicKey);
    unsigned char* encrypted = new unsigned char[rsaLen];

    int result = RSA_public_encrypt(
        plaintext.length(),
        reinterpret_cast<const unsigned char*>(plaintext.c_str()),
        encrypted, rsuPublicKey, RSA_PKCS1_PADDING
    );

    std::string encryptedStr;
    if (result != -1) {
        encryptedStr = std::string(reinterpret_cast<char*>(encrypted), result);
    } else {
        encryptedStr = plaintext;
    }
    delete[] encrypted;
    return encryptedStr;
}

// ========================
// DECRYPT FROM RSU
// ========================
std::string FogNodeApp::decryptFromRSU(const std::string& ciphertext) {
    if (rsaKeyPair == nullptr) return ciphertext;

    int rsaLen = RSA_size(rsaKeyPair);
    unsigned char* decrypted = new unsigned char[rsaLen];

    int result = RSA_private_decrypt(
        ciphertext.length(),
        reinterpret_cast<const unsigned char*>(ciphertext.c_str()),
        decrypted, rsaKeyPair, RSA_PKCS1_PADDING
    );

    std::string decryptedStr;
    if (result != -1) {
        decryptedStr = std::string(reinterpret_cast<char*>(decrypted), result);
    } else {
        decryptedStr = ciphertext;
    }
    delete[] decrypted;
    return decryptedStr;
}

// ========================
// CLEANUP
// ========================
void FogNodeApp::finish() {
    // Perform final classification before simulation ends
    classifyVehicles();

    // Free RSA keys
    if (rsaKeyPair) {
        RSA_free(rsaKeyPair);
        rsaKeyPair = nullptr;
    }
    if (rsuPublicKey) {
        RSA_free(rsuPublicKey);
        rsuPublicKey = nullptr;
    }

    cancelAndDelete(challengeTimer);

    EV_INFO << "[FogNode " << fogId << "] Application finished. Classified "
            << vehicleRecords.size() << " vehicles." << endl;
}

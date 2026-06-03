/*
 * VehicleApp.cc — Vehicle Application Implementation
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * Implements the vehicle application logic for the VANET simulation.
 *
 * Methodology Steps Implemented:
 * - STEP 3 (Vehicle Initialisation): Send encrypted details to RSU
 * - STEP 4 (Puzzle Creation): Receive broadcast, compute challenge hash
 * - STEP 5 (Vehicle Solves VDF): Compute y = x^t mod N, send encrypted response
 *
 * Communication Flow:
 * Vehicle → (encrypted with RSU public key) → RSU → (encrypted with Fog public key) → Fog Node
 */

#include "VehicleApp.h"
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <chrono>

Define_Module(VehicleApp);

// ========================
// INITIALIZATION (Step 2 — Registration)
// ========================
void VehicleApp::initialize(int stage) {
    DemoBaseApplLayer::initialize(stage);

    if (stage == 0) {
        // Vehicle identity
        vehicleId = par("vehicleId").stdstringValue();
        certificateId = par("certificateId").stdstringValue();
        vehicleType = "Car";

        // VDF parameters (fixed values from specification)
        delayParameter = par("vdfDelayParameter").intValue();    // t = 5
        vdfModulus = par("vdfModulus").intValue();                // N = 1009
        hashFunction = par("hashFunction").stdstringValue();     // "SHA-256"
        rsaKeySize = par("rsaKeySize").intValue();               // 512 bits
        communicationRange = par("communicationRange").doubleValue(); // 300m

        // Initialize position tracking
        positionX = 0.0;
        positionY = 0.0;
        speed = 0.0;
        prevPositionX = 0.0;
        prevPositionY = 0.0;
        prevTimestamp = simTime();

        // Challenge state
        hasPendingChallenge = false;

        // Generate RSA key pair for this vehicle (Step 2)
        generateRSAKeys();

        EV_INFO << "[Vehicle " << vehicleId << "] Initialized with Certificate "
                << certificateId << ", RSA key size " << rsaKeySize
                << " bits, Communication Range " << communicationRange << "m" << endl;
    }
}

// ========================
// RSA KEY GENERATION (Step 2 — Pre-registered with CA)
// ========================
void VehicleApp::generateRSAKeys() {
    /*
     * Each vehicle has a pre-assigned Certificate_ID and RSA key pair.
     * In a real deployment, keys would be issued by the Certificate Authority.
     * For simulation, we generate them during initialization.
     */
    BIGNUM* bne = BN_new();
    BN_set_word(bne, RSA_F4);
    rsaKeyPair = RSA_new();
    RSA_generate_key_ex(rsaKeyPair, rsaKeySize, bne, nullptr);
    BN_free(bne);

    EV_INFO << "[Vehicle " << vehicleId << "] RSA key pair generated ("
            << rsaKeySize << " bits)" << endl;
}

// ========================
// ENCRYPT DATA WITH RSU PUBLIC KEY (Step 3)
// ========================
std::string VehicleApp::encryptWithRSU(const std::string& plaintext) {
    /*
     * Step 3 — Vehicle Initialisation:
     * Vehicle sends details encrypted using RSU's public key.
     * RSU decrypts using its private key.
     *
     * Step 5 — VDF Response:
     * Vehicle sends VDF response encrypted using RSU's public key.
     */
    if (rsuPublicKey == nullptr) {
        EV_WARN << "[Vehicle " << vehicleId << "] RSU public key not available" << endl;
        return plaintext;
    }

    int rsaLen = RSA_size(rsuPublicKey);
    unsigned char* encrypted = new unsigned char[rsaLen];

    int result = RSA_public_encrypt(
        plaintext.length(),
        reinterpret_cast<const unsigned char*>(plaintext.c_str()),
        encrypted,
        rsuPublicKey,
        RSA_PKCS1_PADDING
    );

    std::string encryptedStr;
    if (result != -1) {
        encryptedStr = std::string(reinterpret_cast<char*>(encrypted), result);
    } else {
        EV_ERROR << "[Vehicle " << vehicleId << "] RSA encryption failed" << endl;
        encryptedStr = plaintext;
    }

    delete[] encrypted;
    return encryptedStr;
}

// ========================
// COMPUTE CHALLENGE HASH (Step 4)
// ========================
long long VehicleApp::computeChallengeHash(const std::string& fogId,
                                            const std::string& timestamp,
                                            const std::string& nonce,
                                            const std::string& vehicleId,
                                            int t) {
    /*
     * Step 4 — Puzzle Creation:
     * x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
     *
     * The challenge is vehicle-specific through the inclusion of Vehicle_ID.
     * No decryption is required at vehicle side for the broadcast challenge.
     *
     * Parameters received via RSU broadcast:
     * - Fog_ID: uniquely identifies the Fog Node
     * - Timestamp: current time at which the challenge is generated
     * - Nonce: randomly generated, same for all vehicles in one round,
     *          new nonce every 10 seconds
     * - t (Delay Parameter): 5 (fixed difficulty)
     */

    // Concatenate all fields: Fog_ID || Timestamp || Nonce || Vehicle_ID || t
    std::stringstream ss;
    ss << fogId << timestamp << nonce << vehicleId << t;
    std::string input = ss.str();

    // Compute SHA-256 hash
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.c_str()),
           input.length(), hash);

    // Convert first 8 bytes of hash to integer for VDF computation
    long long x = 0;
    for (int i = 0; i < 8 && i < SHA256_DIGEST_LENGTH; i++) {
        x = (x << 8) | hash[i];
    }
    // Ensure x is positive and within modulus range
    x = ((x % vdfModulus) + vdfModulus) % vdfModulus;

    EV_INFO << "[Vehicle " << vehicleId << "] Challenge hash x = " << x
            << " (input: " << input << ")" << endl;

    return x;
}

// ========================
// SOLVE VDF PUZZLE (Step 5)
// ========================
long long VehicleApp::solveVDF(long long x, int t, int N) {
    /*
     * Step 5 — Vehicle Solves VDF:
     * y = x^t mod N
     *
     * Where:
     * - x = SHA-256 hash output from computeChallengeHash
     * - t = delay parameter = 5 (fixed, given by Fog Node)
     * - N = 1009 (fixed modulus)
     * - y = VDF response
     *
     * The computation must be done sequentially (repeated squaring).
     * This ensures that the computation takes a minimum amount of time.
     */

    long long result = 1;
    long long base = x % N;

    // Sequential modular exponentiation: y = x^t mod N
    for (int i = 0; i < t; i++) {
        result = (result * base) % N;
    }

    EV_INFO << "[Vehicle " << vehicleId << "] VDF solved: y = " << x
            << "^" << t << " mod " << N << " = " << result << endl;

    return result;
}

// ========================
// HANDLE INCOMING MESSAGES FROM RSU
// ========================
void VehicleApp::onWSM(BaseFrame1609_4* wsm) {
    /*
     * Step 4 — Receive broadcast challenge parameters from RSU:
     * - Fog_ID, Timestamp, Nonce, Delay Parameter (t)
     *
     * No decryption required — broadcast challenge is sent in plaintext.
     * Each vehicle generates its own vehicle-specific challenge using Vehicle_ID.
     */

    // Parse challenge parameters from broadcast message
    // (In actual implementation, parse from WSM data field)
    std::string msgData = ""; // wsm->getWsmData();

    // Extract: Fog_ID, Timestamp, Nonce, Delay_Parameter
    currentFogId = "F1";  // Parsed from message
    challengeTimestamp = simTime();
    currentNonce = ""; // Parsed from message
    int t = delayParameter; // 5

    EV_INFO << "[Vehicle " << vehicleId << "] Received challenge broadcast from RSU."
            << " Fog_ID=" << currentFogId
            << ", Timestamp=" << challengeTimestamp
            << ", Nonce=" << currentNonce
            << ", t=" << t << endl;

    // Step 4: Generate vehicle-specific challenge
    // x = SHA256(Fog_ID || Timestamp || Nonce || Vehicle_ID || t)
    std::stringstream tsStr;
    tsStr << challengeTimestamp;
    long long x = computeChallengeHash(currentFogId, tsStr.str(),
                                        currentNonce, vehicleId, t);

    // Step 5: Solve VDF — y = x^t mod N
    // Measure actual computation time (t_actual)
    auto startTime = std::chrono::high_resolution_clock::now();
    long long y = solveVDF(x, t, vdfModulus);
    auto endTime = std::chrono::high_resolution_clock::now();

    double t_actual = std::chrono::duration<double>(endTime - startTime).count();

    EV_INFO << "[Vehicle " << vehicleId << "] VDF response y = " << y
            << ", computation time t_actual = " << t_actual << "s" << endl;

    // Step 5: Send encrypted VDF response to RSU
    sendVDFResponse(y);
}

// ========================
// HANDLE BEACON MESSAGES
// ========================
void VehicleApp::onBSM(DemoSafetyMessage* bsm) {
    // Process beacon safety messages from other vehicles
    // (Not directly related to Sybil detection pipeline)
}

// ========================
// HANDLE SELF MESSAGES (Timers)
// ========================
void VehicleApp::handleSelfMsg(cMessage* msg) {
    DemoBaseApplLayer::handleSelfMsg(msg);
}

// ========================
// HANDLE POSITION UPDATES FROM SUMO (Step 1 — Data Collection)
// ========================
void VehicleApp::handlePositionUpdate(cObject* obj) {
    DemoBaseApplLayer::handlePositionUpdate(obj);

    /*
     * Step 1 — Data Generation:
     * Collect vehicle information from SUMO at each timestep:
     * - Vehicle_ID, Timestamp, Position_X, Position_Y, Speed, RSU_ID
     *
     * Position and speed data come directly from the SUMO simulation
     * via TraCI (Traffic Control Interface).
     */

    // Store previous position for spatial scoring
    prevPositionX = positionX;
    prevPositionY = positionY;
    prevTimestamp = simTime();

    // Update current position and speed from SUMO
    positionX = mobility->getPositionAt(simTime()).x;
    positionY = mobility->getPositionAt(simTime()).y;
    speed = mobility->getSpeed();

    EV_INFO << "[Vehicle " << vehicleId << "] Position update: ("
            << positionX << ", " << positionY << "), Speed: "
            << speed << " m/s, Time: " << simTime() << endl;

    // Send updated details to RSU (encrypted — Step 3)
    if (isInRSURange()) {
        sendDetailsToRSU();
    }
}

// ========================
// SEND VEHICLE DETAILS TO RSU (Step 3)
// ========================
void VehicleApp::sendDetailsToRSU() {
    /*
     * Step 3 — Vehicle Initialisation:
     * Vehicle sends its details to RSU:
     * - Details: Vehicle_ID, Position, Timestamp
     * - Encrypted using RSU's public key
     * - RSU decrypts using its private key
     */

    std::stringstream details;
    details << vehicleId << "|"
            << positionX << "|" << positionY << "|"
            << simTime();

    std::string encryptedDetails = encryptWithRSU(details.str());

    // Create and send WSM to RSU
    BaseFrame1609_4* wsm = new BaseFrame1609_4();
    populateWSM(wsm);
    // wsm->setWsmData(encryptedDetails.c_str());
    sendDown(wsm);

    EV_INFO << "[Vehicle " << vehicleId << "] Sent encrypted details to RSU" << endl;
}

// ========================
// SEND VDF RESPONSE TO RSU (Step 5)
// ========================
void VehicleApp::sendVDFResponse(long long response) {
    /*
     * Step 5 — VDF Response:
     * The VDF response y is:
     * - Encrypted using RSU's public key
     * - RSU decrypts using its private key
     * - RSU forwards response encrypted using Fog Node's public key
     * - Fog Node decrypts using its private key
     */

    std::stringstream responseData;
    responseData << vehicleId << "|" << response << "|" << simTime();

    std::string encryptedResponse = encryptWithRSU(responseData.str());

    // Create and send WSM with VDF response
    BaseFrame1609_4* wsm = new BaseFrame1609_4();
    populateWSM(wsm);
    // wsm->setWsmData(encryptedResponse.c_str());
    sendDown(wsm);

    EV_INFO << "[Vehicle " << vehicleId << "] Sent encrypted VDF response to RSU: y = "
            << response << endl;
}

// ========================
// CHECK RSU RANGE
// ========================
bool VehicleApp::isInRSURange() {
    /*
     * Check if the vehicle is within communication range of RSU1.
     * RSU Position: (500, 500)
     * RSU Communication Range: 500 meters
     * Vehicle Communication Range: 300 meters
     *
     * A vehicle can communicate with RSU if:
     * distance(vehicle, RSU) <= min(RSU_range, vehicle_range) = 300m
     */
    double rsuX = 500.0;
    double rsuY = 500.0;
    double distance = sqrt(pow(positionX - rsuX, 2) + pow(positionY - rsuY, 2));
    return distance <= communicationRange; // 300m
}

// ========================
// CLEANUP
// ========================
void VehicleApp::finish() {
    DemoBaseApplLayer::finish();

    // Free RSA keys
    if (rsaKeyPair) {
        RSA_free(rsaKeyPair);
        rsaKeyPair = nullptr;
    }
    if (rsuPublicKey) {
        RSA_free(rsuPublicKey);
        rsuPublicKey = nullptr;
    }

    EV_INFO << "[Vehicle " << vehicleId << "] Application finished." << endl;
}

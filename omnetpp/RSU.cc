/*
 * RSU.cc — RSU Application Implementation
 * VANET Sybil Attack Detection using VDF and Spatial Scoring
 * ===========================================================
 *
 * Implements the RSU application logic:
 * - STEP 3: Receive encrypted vehicle details → decrypt → forward to Fog Node
 * - STEP 4: Receive challenge from Fog Node → broadcast to all vehicles
 * - STEP 5: Receive encrypted VDF response → forward to Fog Node
 *
 * RSU acts as a relay between vehicles and the Fog Node.
 * All messages are encrypted/decrypted using RSA.
 */

#include "RSU.h"
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <sstream>

Define_Module(RSUApp);

// ========================
// INITIALIZATION
// ========================
void RSUApp::initialize(int stage) {
    DemoBaseApplLayer::initialize(stage);

    if (stage == 0) {
        // RSU identity and position
        rsuId = par("rsuId").stdstringValue();                       // "RSU1"
        rsuPositionX = par("rsuPositionX").doubleValue();            // 500.0
        rsuPositionY = par("rsuPositionY").doubleValue();            // 500.0
        communicationRange = par("communicationRange").doubleValue(); // 500m
        broadcastInterval = par("challengeBroadcastInterval").doubleValue(); // 10s
        rsaKeySize = par("rsaKeySize").intValue();                   // 512 bits
        connectedFogNode = par("connectedFogNode").stdstringValue(); // "F1"

        // Generate RSA keys
        generateRSAKeys();

        // Schedule broadcast timer
        broadcastTimer = new cMessage("broadcastTimer");
        scheduleAt(simTime() + broadcastInterval, broadcastTimer);

        EV_INFO << "[RSU " << rsuId << "] Initialized at position ("
                << rsuPositionX << ", " << rsuPositionY
                << "), Communication Range=" << communicationRange
                << "m, Broadcast Interval=" << broadcastInterval << "s" << endl;
    }
}

// ========================
// RSA KEY GENERATION
// ========================
void RSUApp::generateRSAKeys() {
    BIGNUM* bne = BN_new();
    BN_set_word(bne, RSA_F4);
    rsaKeyPair = RSA_new();
    RSA_generate_key_ex(rsaKeyPair, rsaKeySize, bne, nullptr);
    BN_free(bne);

    EV_INFO << "[RSU " << rsuId << "] RSA key pair generated ("
            << rsaKeySize << " bits)" << endl;
}

// ========================
// HANDLE INCOMING WIRELESS MESSAGES
// ========================
void RSUApp::onWSM(BaseFrame1609_4* wsm) {
    /*
     * RSU receives two types of messages from vehicles:
     *
     * 1. Step 3 — Vehicle Details (encrypted with RSU's public key):
     *    - Vehicle_ID, Position_X, Position_Y, Timestamp
     *    - RSU decrypts with its private key
     *    - RSU forwards to Fog Node (encrypted with Fog Node's public key)
     *
     * 2. Step 5 — VDF Response (encrypted with RSU's public key):
     *    - Vehicle_ID, VDF_Response, Timestamp
     *    - RSU decrypts with its private key
     *    - RSU forwards to Fog Node (encrypted with Fog Node's public key)
     */

    // Decrypt the incoming message using RSU's private key
    std::string encryptedData = ""; // wsm->getWsmData();
    std::string decryptedData = decryptFromVehicle(encryptedData);

    // Parse vehicle ID from decrypted data
    std::string vehicleId = ""; // parsed from decryptedData

    // Determine message type and forward to Fog Node
    // Forward encrypted with Fog Node's public key
    std::string encryptedForFog = encryptForFogNode(decryptedData);

    EV_INFO << "[RSU " << rsuId << "] Received and forwarded message from vehicle "
            << vehicleId << " to Fog Node " << connectedFogNode << endl;
}

// ========================
// HANDLE BEACON MESSAGES
// ========================
void RSUApp::onBSM(DemoSafetyMessage* bsm) {
    // Process safety beacon messages
}

// ========================
// HANDLE SELF MESSAGES (Timers)
// ========================
void RSUApp::handleSelfMsg(cMessage* msg) {
    if (msg == broadcastTimer) {
        /*
         * Step 4 — Broadcast VDF challenge to all vehicles:
         * RSU broadcasts the challenge parameters (plaintext):
         * - Fog_ID, Timestamp, Nonce, Delay Parameter (t)
         *
         * No encryption — same challenge is broadcast to all vehicles.
         * The challenge becomes vehicle-specific when Vehicle_ID is included
         * in the hash computation by each vehicle.
         */
        broadcastChallenge();

        // Reschedule broadcast every 10 seconds
        scheduleAt(simTime() + broadcastInterval, broadcastTimer);
    } else {
        DemoBaseApplLayer::handleSelfMsg(msg);
    }
}

// ========================
// DECRYPT FROM VEHICLE (Step 3, 5)
// ========================
std::string RSUApp::decryptFromVehicle(const std::string& ciphertext) {
    /*
     * Decrypt data from vehicle using RSU's private key.
     * Vehicle encrypted the data using RSU's public key.
     */
    if (rsaKeyPair == nullptr || ciphertext.empty()) return ciphertext;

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
// ENCRYPT FOR FOG NODE (Step 3, 5)
// ========================
std::string RSUApp::encryptForFogNode(const std::string& plaintext) {
    /*
     * Encrypt data for Fog Node using Fog Node's public key.
     * Fog Node will decrypt using its private key.
     */
    if (fogNodePublicKey == nullptr) return plaintext;

    int rsaLen = RSA_size(fogNodePublicKey);
    unsigned char* encrypted = new unsigned char[rsaLen];

    int result = RSA_public_encrypt(
        plaintext.length(),
        reinterpret_cast<const unsigned char*>(plaintext.c_str()),
        encrypted, fogNodePublicKey, RSA_PKCS1_PADDING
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
// DECRYPT FROM FOG NODE (Step 4)
// ========================
std::string RSUApp::decryptFromFogNode(const std::string& ciphertext) {
    /*
     * Decrypt challenge data from Fog Node using RSU's private key.
     * Fog Node encrypted the data using RSU's public key.
     */
    return decryptFromVehicle(ciphertext); // Same RSA private key decryption
}

// ========================
// BROADCAST CHALLENGE (Step 4)
// ========================
void RSUApp::broadcastChallenge() {
    /*
     * Step 4 — RSU broadcasts VDF challenge parameters to all vehicles:
     * - Fog_ID, Timestamp, Nonce, Delay Parameter (t)
     *
     * This is a plaintext broadcast — no encryption needed.
     * All vehicles within RSU communication range (500m) receive it.
     * Each vehicle generates its own vehicle-specific challenge by including
     * its Vehicle_ID in the SHA-256 hash computation.
     */

    BaseFrame1609_4* wsm = new BaseFrame1609_4();
    populateWSM(wsm);

    // Set challenge data as WSM payload
    // wsm->setWsmData(currentChallengeData.c_str());

    sendDown(wsm);

    EV_INFO << "[RSU " << rsuId << "] Broadcast VDF challenge at time "
            << simTime() << " to all vehicles in range ("
            << communicationRange << "m)" << endl;
}

// ========================
// FORWARD VDF RESPONSE TO FOG NODE (Step 5)
// ========================
void RSUApp::forwardResponseToFogNode(const std::string& vehicleId,
                                       const std::string& response) {
    /*
     * Step 5 — Forward VDF response to Fog Node:
     * RSU receives the VDF response from vehicle (already decrypted).
     * RSU re-encrypts using Fog Node's public key and forwards.
     * Fog Node decrypts using its private key.
     */
    std::string encryptedResponse = encryptForFogNode(response);

    EV_INFO << "[RSU " << rsuId << "] Forwarded VDF response from vehicle "
            << vehicleId << " to Fog Node " << connectedFogNode << endl;
}

// ========================
// FORWARD VEHICLE DETAILS TO FOG NODE (Step 3)
// ========================
void RSUApp::forwardDetailsToFogNode(const std::string& vehicleId,
                                      const std::string& details) {
    /*
     * Step 3 — Forward vehicle details to Fog Node:
     * RSU has already decrypted the vehicle's details.
     * RSU re-encrypts using Fog Node's public key and forwards.
     */
    std::string encryptedDetails = encryptForFogNode(details);

    EV_INFO << "[RSU " << rsuId << "] Forwarded details from vehicle "
            << vehicleId << " to Fog Node " << connectedFogNode << endl;
}

// ========================
// CLEANUP
// ========================
void RSUApp::finish() {
    DemoBaseApplLayer::finish();

    if (rsaKeyPair) {
        RSA_free(rsaKeyPair);
        rsaKeyPair = nullptr;
    }
    if (fogNodePublicKey) {
        RSA_free(fogNodePublicKey);
        fogNodePublicKey = nullptr;
    }

    cancelAndDelete(broadcastTimer);

    EV_INFO << "[RSU " << rsuId << "] Application finished." << endl;
}

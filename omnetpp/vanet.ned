//
// vanet.ned — Network Description File
// VANET Sybil Attack Detection using VDF and Spatial Scoring
// ==========================================================
//
// This NED file defines the network topology for the VANET simulation:
// - VehicleApp: Vehicle application module (sends/receives VDF challenges)
// - RSUApp: Roadside Unit module (broadcasts challenges, relays responses)
// - FogNodeApp: Fog Node module (generates puzzles, computes scores, classifies)
//
// The network connects vehicles to RSU, and RSU to Fog Node.
// All communication is encrypted using RSA.
//

package vanet.simulations;

import org.car2x.veins.nodes.Car;
import org.car2x.veins.nodes.RSU;

// ========================
// VEHICLE APPLICATION MODULE
// ========================
// Handles: receiving broadcast challenges, computing VDF response,
// encrypting response with RSU public key, sending response.
simple VehicleApp extends org.car2x.veins.modules.application.ieee80211p.DemoBaseApplLayer
{
    parameters:
        @class(VehicleApp);

        // Vehicle identification
        string vehicleId = default("");
        string certificateId = default("");

        // RSA key parameters
        int rsaKeySize = default(512);

        // VDF parameters (received from Fog Node broadcast)
        int vdfDelayParameter = default(5);       // t = 5 (fixed)
        int vdfModulus = default(1009);            // N = 1009 (fixed)
        string hashFunction = default("SHA-256");

        // Communication range: 300 meters
        double communicationRange @unit(m) = default(300m);

    gates:
        // Standard Veins gates inherited from DemoBaseApplLayer
}


// ========================
// RSU APPLICATION MODULE
// ========================
// Handles: receiving vehicle data (encrypted), decrypting, forwarding to Fog Node,
// receiving VDF challenges from Fog Node, broadcasting challenges to vehicles,
// receiving VDF responses from vehicles, forwarding to Fog Node.
simple RSUApp extends org.car2x.veins.modules.application.ieee80211p.DemoBaseApplLayer
{
    parameters:
        @class(RSUApp);

        // RSU identification
        string rsuId = default("RSU1");

        // RSA key parameters
        int rsaKeySize = default(512);

        // Position: (500, 500) as per specification
        double rsuPositionX = default(500.0);
        double rsuPositionY = default(500.0);

        // Communication range: 500 meters
        double communicationRange @unit(m) = default(500m);

        // Broadcast interval: 10 seconds (VDF challenge broadcast)
        double challengeBroadcastInterval @unit(s) = default(10s);

        // Connected Fog Node
        string connectedFogNode = default("F1");

    gates:
        // Standard Veins gates inherited from DemoBaseApplLayer
        // Additional gate for Fog Node connection
        inout fogNodeGate;
}


// ========================
// FOG NODE APPLICATION MODULE
// ========================
// Handles: generating VDF puzzles every 10 seconds, sending to RSU,
// receiving VDF responses, computing Suspicion Scores (VDF + Spatial),
// computing threshold, classifying vehicles as Sybil or Genuine.
simple FogNodeApp
{
    parameters:
        @class(FogNodeApp);

        // Fog Node identification
        string fogId = default("F1");

        // RSA key parameters
        int rsaKeySize = default(512);

        // VDF Challenge parameters
        double challengeInterval @unit(s) = default(10s);  // New puzzle every 10 seconds
        int delayParameter = default(5);                      // t = 5 (fixed)
        int vdfModulus = default(1009);                        // N = 1009 (fixed)
        string hashFunction = default("SHA-256");

        // Nonce generation
        string nonceGenerationMethod = default("random");

        // Threshold method: average of all suspicion scores
        string thresholdMethod = default("average");

        // Score weights
        // Suspicion Score = 0.5 * VDF_Score + 0.5 * Spatial_Score
        double vdfScoreWeight = default(0.5);
        double spatialScoreWeight = default(0.5);

        // Connected RSUs
        string connectedRSUs = default("RSU1,RSU2");

        // Logging
        bool logFogData = default(true);

    gates:
        // Gate for RSU connection(s)
        inout rsuGate[];
}


// ========================
// NETWORK DEFINITION
// ========================
// The main network connecting all modules together.
network VANETSybilDetection
{
    parameters:
        int numVehicles = default(50);  // Varies: 50, 100, 150, 200, 250, 300, 350
        int numRSUs = default(1);
        int numFogNodes = default(1);
        double sybilRatio = default(0.10);  // 10% Sybil nodes

        @display("bgb=1200,1200;bgg=100,1,grey95");

    submodules:
        // Vehicle modules (managed by Veins TraCI)
        vehicle[numVehicles]: Car {
            @display("p=300,400;i=veins/node/car;is=vs");
        }

        // RSU modules
        rsu[numRSUs]: RSU {
            @display("p=500,500;i=veins/node/rsu;is=s");
        }

        // Fog Node modules
        fogNode[numFogNodes]: FogNodeApp {
            @display("p=500,200;i=block/server;is=s");
        }

        // Veins TraCI Manager (manages SUMO connection)
        manager: org.car2x.veins.modules.mobility.traci.TraCIScenarioManagerLaunchd {
            @display("p=100,100;i=block/network2;is=s");
        }

    connections allowunconnected:
        // RSU to Fog Node connection
        rsu[0].fogNodeGate <--> fogNode[0].rsuGate++;
}
